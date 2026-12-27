# Persistence (永続化) と再起動時の挙動

daemon (`vinberod`) の再起動と host の再起動の後に何が残るかを、作ったものごとにまとめたページです。運用スクリプトや構成管理 (Ansible / etc.) で、どの resource を入れ直す必要があるかを判断する基準になります。

## 再起動の後に残るもの

保存先は 3 つです。`state.json`、cplane store (既定で有効)、XDP plugin の記録 (`xdp-plugins/`) で、どれも disk に残るので host の再起動でも戻ります。BPF map の entry は `settings.pin_maps.enabled: true` のときだけ kernel に残り、host の再起動では消えます。BGP で受けた経路は、session が上がって経路を受け直すと戻ります。

表は、daemon を止めて起動し直したとき (pin の有無) と host の再起動の後に何が残るかを示します。`graceful_restart` を有効にすると、停止の間も転送を続けるために、さらに多くが残ります ([graceful restart](#graceful-restart))。

| 作ったもの | `pin_maps` ありの再起動 | `pin_maps` なしの再起動 | host の再起動 |
|---|---|---|---|
| bridge と member (`vrf bridge-attach`、`vrf bridge-member-add`) | 残る (kernel の device)。`state.json` と照合して引き取る | 同じ | `state.json` から作り直す |
| VRF device (`vrf create`)、vrf_id、実行時の AC (`vrf ac-add`)、ingress policy (`vrf policy`) | device は残る。vrf_id、AC、policy は `state.json` から戻す | 同じ | `state.json` から作り直す |
| 実行時に attach した device (`device attach`、interface があるもの) | `state.json` から attach し直す | 同じ | attach し直す |
| L2 headend の回線 (`hl2 create`) | `headend_l2_map` の entry が残る。`state.json` の記録と一致すればそのまま使い、一致しなければ消す | `state.json` から作り直す | `state.json` から作り直す |
| locator (`locator create`) | `state.json` から登録する | 同じ | 同じ |
| Ethernet Segment (`es create`) | `state.json` から戻す。`graceful_restart` は前回の DF と member を残す | `state.json` から戻す | `state.json` から戻す |
| VRF の BGP binding (`vrf-bgp bind`) | `state.json` から戻す | 同じ | 同じ |
| auto-advertise の service SID ([条件](#auto-advertise-の-service-sid)) | pin した entry を引き継ぐ (`graceful_restart`)。それ以外は `state.json` の SID で作り直す | `state.json` の SID で作り直す | `state.json` の SID で作り直す |
| operator の BGP 広告、MUP route、local SR Policy (`bgp advertise-*`、`mup create`、`sr-policy`) | `state.json` から、`--bgp-enabled` の起動で neighbor の接続前に再登録する | 同じ | 同じ |
| map に直接書いた entry と SID の保留 (`sid`、`hv4` / `hv6`、`peer`、`vt`、`fdb` create) | 残る | 失う。同じコマンドで入れ直す | 失う。同じコマンドで入れ直す |
| BGP で受けた経路 (VPN、EVPN、MUP、SR Policy) | 起動時に消す。経路を受け直すと戻る。`graceful_restart` では掃除 (sweep) まで残す | 同じ | 同じ |
| XDP plugin の program (`plugin register`) | 記録した ELF を同じ slot に load し直す | 同じ | 同じ |
| control-plane plugin の登録 (`--bgp-enabled` のとき) | cplane store から復元する | 同じ | 同じ |
| control-plane plugin の local SID | pin した entry は残る。`--bgp-enabled` なら宣言が一致するとき引き継ぐ | 失う。`--bgp-enabled` なら cplane store に記録した address で作り直す | 失う |
| control-plane plugin が書いた経路 (headend、EVPN、SR Policy candidate) | 残る。`--bgp-enabled` のときは宣言か replay で引き取る | 失う。`--bgp-enabled` のときは宣言と replay で作り直す | 失う |
| controller に割り当てた XDP の map の entry (`MAP`) | 残る。`plugin_maps/` の pin を load の前に開き、`graceful_restart` は宣言が届くまで保留する | 失う。controller が入力から作り直す | 失う |
| plugin の公開値 (`publish`) | 失う。読み手は `pending` を受け取り、公開元が宣言し直すと戻る | 同じ | 同じ |
| 観測値 (`observe`) | 起動のたびに vinberod がその時点の値を渡す | 同じ | 同じ |
| 学習した MAC | `fdb_map` の entry が残る。消した peer を指す MAC は消す | 失う。kernel の bridge に残っていれば FDB watcher が読み直す | 失う。通信で学習し直す |
| stats (`stats_map`、`slot_stats_*`) | 失う (reset する) | 同じ | 同じ |
| XDP / TC の attach | 外れる。`graceful_restart` は pin した link を引き継ぐ | 外れる | 外れる |

API だけで組んだ L3 tenant (VRF device、AC、device attach、binding、locator、auto-advertise) と、EVPN auto-advertise で組んだ L2 segment (bridge、member、AC、回線、binding、locator) は、`pin_maps.enabled: false` でも何も入れ直さずに戻ります。`bgp advertise-*`、`mup create`、`sr-policy create` で登録した経路と policy も `state.json` に残り、`--bgp-enabled` の再起動で戻ります。

BGP-LS から経路を計算する plugin (`srpce` など) は、store に残る登録内容 (input policy、起点、intent) から replay で経路を求め直します。store を作れない起動では plugin は復元されません。`state.json` を読めない起動は止まります ([永続化層](#永続化層-statejson))。

既定は外部 controller が source of truth です (`pin_maps.enabled: false`)。`pin_maps.enabled: true` にすると data plane の entry も kernel に残り、daemon 単体でステートフルに運用できます。host の再起動では bpffs の pin が消えるので、pin に頼る行は「pin なし」と同じになります。`graceful_restart` は、停止の間に前回の program が前回の map で転送を続け、起動の最後に自分の program へ差し替えます。停止中に経路が変わった場合の扱いは [graceful restart](#graceful-restart) にあります。

## 永続化層: `state.json`

`state.json` に保存するのは、Network Resource (Bridge / VRF)、実行時に attach した device、VRF オブジェクトの vrf_id と実行時に足した AC、API で作った VRF の BGP binding、L2 headend の回線、locator、Ethernet Segment、VRF の ingress policy、auto-advertise の service SID、operator の local SR Policy / MUP route / BGP 広告、runtime の BGP peer / policy / IRB です。保存先は `settings.state_path` (デフォルト `/var/lib/vinbero/state.json`) です。

control-plane plugin の module と登録内容は別の [cplane store](cplane-plugin.md) に保存します。既定の directory は `settings.cplane_plugins.path` (`/var/lib/vinbero/cplane-plugins`) です。store 有効時は `local-sids/state.json` に local SID の名前と address、locator 定義、dispatch 宣言も保存し、`local-sids.version` で導入済みを記録します。
`pin_maps` の有無にかかわらず、起動時に割り当てを予約します。plugin が同じ SID を宣言し直したときは、pin した entry が宣言どおりなら entry を残し、decap の grant だけを書きます (grant の map は pin しないためです)。locator、argument の長さ、decap VRF を変える宣言は、記録どおりに pin された古い SID を drain させながら新しい address へ移します。slot か aux を変える宣言は、動いている間は entry を消さずに書き換えます。ただし、再起動の後の最初の宣言では entry を消してから作り直すので、その間その SID は止まります。decap VRF が同じ VRF オブジェクトでなくなっている (VRF を消して同じ名前で作り直した) SID は、引き継ぎも同じ address への作り直しもしません。名前は新しい世代の address へ移り、古い entry は消します (「SID の保留」が設定されていれば保留します)。
aux index は pin した entry から読み、VRF ifindex はその時点で求め直します。inventory が欠落・破損している場合は起動を拒否します。store 無効時の SID 名は memory のみです。詳細は [local SID と daemon 再起動](cplane-plugin.md#local-sid-と-daemon-再起動) を参照してください。

store の directory がなく、作ることもできないとき (read-only の file system、volume なしで起動した container)、vinberod は warning を出して store なしで動きます。何も復元せず、control-plane plugin の RPC は path を示す error で `failed_precondition` を返すので、再起動で失われる plugin は登録されません。directory があって開けないとき (読めない、または初めて使うときに書けない) は起動を止めます。そこにある plugin が失われるためです。参照先のない symbolic link を通る path (そこに mount されていない volume) でも起動を止めます。

`pkg/netresource/manager.go` の ResourceManager が起動時にすること:

1. `state.json` を読み、記録された Bridge / VRF device を netlink で確認する。table が 253〜255 の VRF の記録があれば、最初に起動を止める ([vrf.md](vrf.md#kernel-device-facet))。2 つの device の記録が同じ port を持つ場合 (port の移動で元の記録を直さなかった版が書いた state) は、今その port を持つ device に残し、ほかの記録から外して warning を出す。どの device も持っていなければ、member として宣言する最後の記録 (bridge、VRF の順に数えます) に残す
2. 無ければ再作成する (`ip link add` 相当)
3. あるものは Create と同じ検証と収束で adopt する (link 種別、up、不足 member の enslave、VRF table の unreachable default、ifindex の更新)。起動時は記録が宣言する member を別の master からも戻し、host に無ければ起動を拒否する。動作中の Create は、要求に無い member を取らず、host に無くても失敗しない ([vrf.md](vrf.md#kernel-device-facet))
4. 稼働中の `vrf create` や `vrf bridge-attach` は都度 disk に flush する

作成、adopt、起動時の reconcile は、unreachable default を足す前に、table にまだその経路が無ければ保留として保存します (`unreachable_default_pending`)。VRF の record を保存する前に vinberod が終われば、次の起動が保留の family をその table の VRF の record に渡します。途中で失敗した起動は、止まる前にこれらの経路の所有だけを保存し、ほかの内容は次の起動が決め直します ([vrf.md](vrf.md#kernel-device-facet))。これにより、`sudo reboot` の後でも `vinbero vrf show` の BRIDGE / BD_ID 列に以前と同じ Bridge が見えます。

堅牢性は次の 4 点で担保します。

- 書き込みは atomic です。同じ directory の temp file に書いて fsync してから rename し、directory も fsync するので、書き込み途中の crash や ENOSPC でも直前の `state.json` が無傷で残ります
- 同時に来た変更は、まとめて 1 回の書き込みで保存します (group commit)。RPC が成功を返すのは、その変更を含む書き込みが fsync を終えた後です。AC の追加と削除、device の attach と detach は、lock を離してから書き込みを待つので、pod の作成と削除が続く間も RPC が 1 回ずつ fsync を待って並ぶことはありません
- 保存の失敗は RPC エラーとして返ります。device、bridge、VRF の RPC は kernel device とメモリ上の記録を巻き戻さず、次に成功した保存が全量を書き直して収束します。ほかの record の RPC は何も変えずに失敗します (各節を参照してください)
- boot の reconcile は fail-closed です。state の entry が実体化できない場合 (member NIC の消失、名前を別種の link に取られた等) は、entry 名と修復手順を示すエラーで起動を拒否します。stale な ifindex のまま続行すると FDB watcher / EVPN / SID 参照ガードが誤った index で動くためです。parse できない `state.json` も起動を拒否します

VRF オブジェクトは `vrf_objects` に保存します。`next_vrf_id` は次に割り当てる id、`entries` は VRF 名ごとの `vrf_id` と `runtime_acs` です。`runtime_acs` の `remove_with_interface` は、interface が消えたら外す AC の印です ([vrf.md](vrf.md#ingress-facet))。kernel device を持たない VRF もここに入ります。`config` は、その VRF を起動時の読み込み (config file か、device / bridge の record) が作ったことを示します。

```json
"vrf_objects": {
  "next_vrf_id": 3,
  "entries": [
    {"name": "tenant-a", "vrf_id": 1, "runtime_acs": [{"interface": "vb1a2b3c", "vlan": 0, "remove_with_interface": true}]},
    {"name": "tenant-b", "vrf_id": 2, "config": true}
  ]
}
```

`vrf_objects` が無い state も読めます。その場合は起動時に id を割り当て、次の保存から記録します。次の state は起動を拒否します。いずれも削除済みの VRF の id や予約済みの id 0 を別の VRF に渡すおそれがあるためです。

- `vrf_objects` があるのに `next_vrf_id` (1 以上) か `entries` が欠けている
- `next_vrf_id` が上限の 4294967294 を超えている
- `next_vrf_id` 以上の `vrf_id` を持つ entry がある

pin した map に `state.json` が記録していない vrf_id の状態が残っている場合 (state.json を失った、保存できなかった、など)、起動時はその id より上から割り当て、その id の headend entry を消します。起動時の順序と、interface が消えた AC の扱いは [vrf.md](vrf.md#永続化と-boot) を参照してください。

`state.json` の format は内部実装扱いで、手編集は非推奨です。`vinbero` CLI 経由で操作してください (例外は、起動が示す修復手順、downgrade 前の記録の削除、bridge record の owning VRF 付け替えです)。

### VRF の BGP binding

`vinbero vrf-bgp bind`、`vrf-bgp update`、`vrf-bgp rt add` / `rt remove`、`vrf-bgp family add` / `family remove` (CNI の ADD が作る binding を含む) で作った、または変えた binding は `runtime_vrf_bindings` に保存します。L3 と L2 を区別せず binding 全体を保存し、`vrf-bgp unbind` で消えます。config の `bgp.vrf_bindings` は保存しません。`max_prefixes`、`mup_gtp4_source_prefix`、`endpoint_behavior`、`evpn_rt5` も、設定していれば保存します。

起動時の扱いは次のとおりです。

- config が同じ VRF を `bgp.vrf_bindings` で bind していれば config を使い、保存した binding は捨てて `state.json` から消します (warning を 1 行)。後で config からその binding を消しても、保存していた binding は戻りません
- config が bind している VRF に API で加えた変更は、メモリと data plane には反映しますが保存しません。次の起動で config の binding に戻ります
- 復元は BGP の有無に関係なく、BGP session の起動、経路の受信、auto-advertise、plugin の復元より前に終えます
- binding が名前を挙げる VRF は、config が宣言しなくなっても、その vrf_id のまま残ります
- この起動に無い family (`bgp.global.opaque_families` から消えた opaque family など) を挙げる binding は、その family ごと戻して warning を 1 つ出します。その family は効かず、`vinbero vrf-bgp list` は理由を添えて `pending` と示します。使える family を追加するか、次の起動で family が戻ると有効になります。`vrf-bgp update` は binding の family を送り直すので、pending の family がある間は拒否されます
- 保存した binding に以前の opaque family `ls` があると、`vinbero vrf-bgp list` は `ls` を `pending` と表示します。BGP-LS は VRF に bind できないので、別の名前で family と route target を設定し直してください
- `endpoint_behavior` に plugin の codepoint を持つ binding は、plugin が SID を宣言し直すまで経路を広報しません ([srv6_bgp.md](srv6_bgp.md#広報と取り消し))
- auto-advertise を有効にできない場合 (挙げる locator が無い: config に負けて捨てた、locator を保存しない版の state から起動した、など) は、warning を出して起動を続けます。binding は残り、auto-advertise だけが止まります。locator を登録してから同じ内容で `vrf-bgp bind` を実行すると広告を始めます。config の binding では、VPN の経路の auto-advertise を有効にできなければ起動を止めます。EVPN auto-advertise は、どちらの binding でも warning を出して起動を続けます ([vrf.md](vrf.md))

binding の RPC は、`state.json` への書き込みが成功したときだけ成功を返します。書き込みに失敗した RPC は binding を変えないので、同じ RPC を繰り返せばやり直せます。bind は `state.json` に書いてから経路の import と EVPN の広告に使い始め、unbind は `state.json` から消してから外します。書き込んだ後、RPC が結果を返す前に vinberod が止まった場合は、書いた内容で再起動します。

- `runtime_vrf_bindings` が無い `state.json` は、保存した binding が無いものとして読みます
- この版が知らない field を binding の record に持つ `state.json` は、起動を拒否します。新しい版が書いた import の制限を黙って捨てると、別の tenant の経路を取り込むおそれがあるためです
- `runtime_vrf_bindings` を知らない版の vinberod は、この field を読まずに起動し、次に `state.json` を書くときに消します。downgrade の前に `state.json` を控えてください
- 65535 を超える AS 番号を 10 進で読めない前の版は、この版が保存した `70000:100` を `65535:100` として広報します。点で区切った `1.4464:100` で作った binding も、次の保存で 10 進に変わります。downgrade のときは控えた `state.json` を使うか、点で区切った形で bind し直してください

### L2 headend の回線

`vinbero hl2 create` (`HeadendL2Create`、CNI を含む) で作った回線は `runtime_l2_circuits` に保存します。`hl2 delete`、`hl2 flush`、interface の削除 (link watcher が回線ごと消します) はここからも消します。回線は `headend_l2_map` と同じく ifindex と VLAN で決まり、`interface` と `mac` は作成した時点 (または daemon が見た rename の後) の名前と hardware address です。

起動時は、保存した ifindex の interface が今も同じ名前と hardware address を持つときだけ回線を戻します。推測では戻しません。

- interface が消えている、同じ名前の interface が別の ifindex で作り直されている、ifindex を別の interface が使っている (名前か hardware address が違う): 回線を戻さず、記録を消して warning を出します。pin した map にその key の entry が残っていれば、それも消します。新しい interface が古い回線を引き継がないためです。回線が要るなら、その interface で作り直してください
- 一致する: entry と ESI を書き直します。pin した map では entry が残り ESI (`headend_l2_ext_map`) は消えているので、ここで ESI が戻ります

稼働中の rename と hardware address の変更は link watcher が記録に反映します。daemon が止まっている間の rename では回線は戻りません。

復元は state を読んだ直後、VRF table の reconcile と XDP attach より前に行います。table を閉じるかの判断は `headend_l2_map` を見るので、pin の有無にかかわらず保存した回線のある table は開けておきます ([vrf.md](vrf.md#encap-の外側の経路))。

RPC は、`headend_l2_map` と `state.json` の両方を書けたときだけ成功を返します。

- 作成: map に書いてから保存します。保存に失敗したら map を元に戻し、エラーを返します
- 削除: 記録に削除中の印 (`deleting`) を付けて保存し、map から消し、記録を消して保存します。map の削除か最後の保存に失敗したら、記録は削除中のままエラーを返します。同じ削除を繰り返すか次の起動で、削除が完了します。起動時は削除中の回線を戻さず、pin した map の entry を消します
- `hl2 flush` も同じで、全回線に削除中の印を付けてから map を空にし、記録を消します
- interface が消えた回線の削除: 名前がもう解決できなくても、その名前と VLAN の記録が残っていて、その ifindex をほかの interface が使っていなければ (link watcher が消す前など) 消して成功を返します。ifindex をほかの interface が使っているとき、記録も entry も無いときは `not_found` です

作成の map への書き込みと保存の間で daemon が強制終了すると、pin した map には記録の無い entry が残ります。RPC は成功を返していません。記録の無い entry は取り込まず、そのまま残します (作り直すと記録されます)。

- `runtime_l2_circuits` が無い `state.json` は、保存した回線が無いものとして読みます
- この版が知らない field を持つ記録、同じ ifindex と VLAN の記録が 2 つある state、mode や ESI を解釈できない記録は起動を拒否します
- この field を知らない版の vinberod は、field を読まずに起動し、次に `state.json` を書くときに消します。downgrade の前に `state.json` を控えておき、回線は作り直してください

### locator

`vinbero locator create` (`LocatorCreate`) で登録した locator は `runtime_locators` に登録した順で保存し、`locator delete` (`--force` を含む) で消えます。config の `bgp.locators` は保存しません。`prefix` は host bit を落とした形、`behavior` は `classic`、`usid`、`replace_csid` のいずれかです。

起動時は BGP の有無に関係なく、cplane plugin の SID 予約と (BGP を有効にした起動では) config の locator の登録の後、BGP の applier、exporter、plugin、session、RPC server の前に、登録した順で復元します。予約の後なので、plugin が持つ function は locator を戻した時点で使用中です。binding の適用と広告より前なので、auto-advertise の SID、受信した経路の encap source (`bgp.global.source_locator`)、plugin の locator 参照は、最初から戻した locator を使います。

- config が同じ名前の locator を `bgp.locators` で宣言している、または config の locator が同じ prefix を持つ場合は config を使い、保存した locator は捨てて `state.json` から消します (warning を 1 行)
- config が宣言する名前の locator を API で作る、または消す変更は、メモリには反映しますが保存しません。名前は BGP の有無に関係なく config のものです
- IPv4-mapped (`::ffff:0:0/96` の中) の SID を作りうる locator は登録できません。以前の版が保存したものは、warning を出して捨てて `state.json` から消します
- prefix が unspecified address と loopback address (`::/127`)、link-local address (`fe80::/10`)、multicast address (`ff00::/8`) のいずれかを含む locator は、起動時も API でも warning を出して登録します。その SID の一部がそうした address になりうるためで、そうした SID を載せた VPN、MUP、EVPN の経路は拒否します
- 戻した locator からの割り当ては、`state.json` の `service_sids` に記録された SID を優先して再利用します ([auto-advertise の service SID](#auto-advertise-の-service-sid))
- locator が function から作る address に entry、hold、予約のいずれかがあれば、別の割り当てには使えません。entry がなかった SID を削除しても、別の処理が書き込みに先立って取った予約は残ります
- 前回の auto-advertise や EVPN の exporter が作った SID で、この起動が引き継がなかったものは、`graceful_restart: true` では graceful restart の掃除で、`false` では起動時に消します。BGP を無効にした起動は config の locator を登録しないので、こうした SID を消さずに残します
- locator の自動の割り当ては、空いている function を位置の順に、auto の範囲を一周ずつ回りながら渡します。位置も解放した function の記録も保存しないので、再起動の後は位置が範囲の先頭から始まり、再起動の前に解放した function も飛ばしません
- 同じ prefix の action を変えても function は使用中のままです。入れ子の locator が同じ address を作れる場合、どれかを強制削除しても、残る locator からその address を割り当てることはできません

作成時は SID の一覧を確認し、locator の名前と prefix を予約してから `state.json` に保存します。保存中は manager の lock を放すので、別の locator からは割り当てができます。削除時は使用中かどうかを確かめ、その locator からの割り当てを止めて保存します。rename 後に directory の同期だけが失敗した場合は、file とメモリの両方に変更を残し、warning を出して次の保存で書き直します。

- `runtime_locators` が無い `state.json` は、保存した locator が無いものとして読みます
- この版が知らない field を持つ記録、名前が空・prefix や behavior を解釈できない・bit 長が合わない記録、同じ名前か同じ prefix の記録が 2 つある state は起動を拒否します。cplane plugin の SID 予約と layout が合わない記録も起動を拒否します
- この field を知らない版の vinberod は、field を読まずに起動し、次に `state.json` を書くときに消します。downgrade の前に `state.json` を控えておき、locator は config で宣言するか登録し直してください

### Ethernet Segment

`vinbero es create` (`EsCreate`) で作った Ethernet Segment は `runtime_ethernet_segments` に ESI の順で保存します。`es df-set` / `es df-clear` は記録の DF を書き換え、`es delete` はここから消します。`df_pe_src_addr` は operator が決めた DF です。BGP の DF 選出が書いた DF は記録しません。`rd` は RT4 の auto-advertise に使う RD で、`esi_map` には無いのでここにだけ残ります。

Ethernet Segment は `pin_maps` の有無にかかわらず `state.json` から戻ります。`esi_map` と `esi_peer_map` も pin しますが、起動のたびに組み立て直す state として扱います (`pkg/bpf/bpf.go` の `pinnedRebuiltMaps`)。復元は `esi_map` を `state.json` から書き、`state.json` に無い entry を消します。`esi_peer_map` は BGP の applier が受信した RT4 から書きます。

- 復元は state を読んだ直後、L2 headend の回線の復元の前に行います。VRF table の reconcile、EVPN の掃除、XDP attach、BGP より前です
- 記録は interface を持たないので、照合せずに戻します。ESI を持つ回線は回線の規則 (ifindex、名前、hardware address の一致) で戻るかどうかが決まり、interface が消えた回線は戻りませんが Ethernet Segment は戻ります
- 起動時には記録した DF を `esi_map` に書き、BGP の DF 選出がその segment について他の PE の RT4 を受けるまで、それが DF のままです。例外は EVPN auto-advertise が有効なときの `rd` を持つ segment で、ESI が受け付ける形なら起動時に BGP の DF 選出が DF を決めます ([srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon))
- state の Ethernet Segment または回線の ESI が受け付ける形でないときも起動は止まりません。どちらも data plane に戻しますが警告に ESI を示し、Ethernet Segment は起動時の DF の選出と RT4 の広告を行いません。`vinbero es delete` (回線は `hl2 delete`) で消して、正しい ESI で作り直してください
- BGP を有効にした起動では、session の起動の後に local attach の DF を選び直し、EVPN auto-advertise が有効で `rd` を持つものの RT4 を広告します
- `pin_maps` と BGP を有効にした `graceful_restart` では、前回の run が `esi_map` と `esi_peer_map` に残した DF と member を、peer から EVPN の End-of-RIB が最初に届くまで (届かないときは掃除まで) 残します ([graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry))

RPC は `esi_map` と `state.json` の両方を書けたときだけ成功を返します。作成は map に書いてから保存し、保存に失敗したら map を元に戻します。削除は map から消してから保存し、失敗したら entry を書き戻します。失敗した作成と削除の後は、BGP の applier が segment を map から読み直します (その間に受けた RT4 が、書き戻す前の entry を見たかもしれないためです)。`df-set` / `df-clear` も同じで、失敗したら前の DF に戻します。map の書き込みと保存の間で daemon が強制終了すると、次の起動は `state.json` の内容で始まります。

- `runtime_ethernet_segments` が無い `state.json` は、保存した Ethernet Segment が無いものとして読みます
- この版が知らない field を持つ記録、ESI (全 0 を含む)、address、`redundancy_mode` を解釈できない記録、同じ ESI の記録が 2 つある state は起動を拒否します
- この field を知らない版の vinberod は、field を読まずに起動し、次に `state.json` を書くときに消します。downgrade の前に `state.json` を控えておき、Ethernet Segment は作り直してください

### VRF の ingress policy

`vinbero vrf policy` (`VrfSetPolicy`) で決めた ingress policy (default-deny と deny action) は `runtime_vrf_policy` に保存します。policy は daemon 全体で 1 つです。

- config file に `vrfs.default_deny` か `vrfs.deny_action` の key があれば、値が既定と同じでも policy は config のものです。そのとき `vrf policy` の変更はメモリと data plane には反映しますが保存せず、次の起動で config の値に戻ります。保存した policy があれば捨てて `state.json` から消し、warning を 1 行出します
- config が policy を書いていなければ、起動時に config の VRF を読んだ後、`ingress_vrf_map` と policy を書く前 (XDP attach より前) に保存した policy を戻します。attach の後の最初のパケットから戻した policy が効きます

RPC は、data plane と `state.json` の両方を書けたときだけ成功を返します。保存に失敗したら、メモリと data plane を前の policy に戻して `internal` を返します。

- `runtime_vrf_policy` が無い `state.json` は、保存した policy が無いものとして読みます (config の値を使います)
- この版が知らない field を持つ記録、`deny_action` が `drop` / `pass` 以外の記録は起動を拒否します
- この field を知らない版の vinberod は、field を読まずに起動し、次に `state.json` を書くときに消します

### auto-advertise の service SID

auto-advertise の exporter が作った L3 の End.DT4 / End.DT6 / End.DT46 と EVPN の End.DT2 / End.DT2M の SID は、対象の VRF 名 (EVPN では `bd_id` と VRF 名) とともに `service_sids` に SID の順で保存します。SID を作ると記録を足し、VRF の unbind や bridge の detach など明示的な無効化で記録を消します。daemon の通常終了 (`SIGTERM` 等) では記録を残すため、次回の起動でも同じ VRF / bridge domain に同じ SID 値を再割り当てします (`pin_maps` や `graceful_restart` の有無を問いません)。

```json
"service_sids": [
  {"sid": "fd00:1:1:10::", "vrf": "vrf-a", "behavior": "End.DT4"},
  {"sid": "fd00:1:1:11::", "vrf": "vrf-a", "behavior": "End.DT6"},
  {"sid": "fd00:1:1:12::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2"},
  {"sid": "fd00:1:1:13::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2M"}
]
```

- 通常再起動 (`graceful_restart: false`): 起動時に有効な VRF binding と bridge domain の保存済み SID を、ほかの割り当て (新規 VRF や plugin の復元) より先に locator 上で予約し、exporter がその SID で entry を作り直します。`default_locator` を変えた場合や、別の固定 SID / plugin に function を取られている場合は新しい SID を採番して記録を更新します。無効になっていた VRF / bridge domain の古い記録は自動で整理します
- `graceful_restart: true`: pin 済みの entry が残っている起動では、記録の VRF の名前と behavior が一致し、その VRF の device の ifindex が entry の ifindex と一致する End.DT4 / End.DT6 / End.DT46 をそのまま引き継ぎます。EVPN の End.DT2 / End.DT2M は、behavior と locator が一致し、`service_sids` の記録が同じ behavior と `bd_id` を持ち、entry の `bd_id` と bridge の ifindex がその bridge domain のものと一致するときに引き継ぎます。一致する entry が無い bridge domain には、pin 済み entry が無い起動と同じように保存した SID を優先して割り当てます。locator を force で消して同じ名前で別の prefix や構成の locator を作り直したときは、新しい locator が持たない前の SID は引き継がず、新しい locator から割り当てて、前の SID は掃除で消します
- 前回の End.DT2 / End.DT2M の entry のうち、`bd_id` と bridge の ifindex の組がどの bridge domain のものでもなくなったものは、この起動の bridge domain を有効にする前に消します。消した SID ごとに `graceful restart: the bridge domain an L2 service SID of the earlier run was minted for no longer has the bridge device it decaps into; removing the SID now` を log に出します
- 起動時に、記録の VRF が無いか、その VRF の device が entry と別の ifindex になっていれば、その SID をすぐに消します。`graceful restart: the VRF a service SID of the earlier run was minted for no longer has the device it decaps into; removing the SID now` を SID ごとに 1 行出します。消せなかった SID は掃除まで残しますが、どの VRF も引き継ぎません
- `service_sids` を持たない `state.json` から起動したときや、記録を書けないまま daemon が止まったときは、SID に記録がありません。`graceful_restart: true` では記録の無い SID をどの VRF も引き継がず、新しい SID を作って広告し、前回の SID は掃除で消えます。`graceful restart: no record names the VRF of a service SID of the earlier run` を SID ごとに 1 行出します
- 記録の書き込みに失敗しても、SID の作成と削除はそのまま進みます。warning を出し、記録の変更はメモリに残して、次に `state.json` を書くときに書きます
- この版が知らない field を持つ記録は起動を拒否します。SID、VRF / `bd_id`、behavior を解釈できない記録は warning を出して読み飛ばします
- `service_sids` 自体を知らない古い版の vinberod はこの field を読まずに起動し、次に `state.json` を書くときに消します。`service_sids` は読むが `bd_id` を知らない版へ downgrade する場合、EVPN の記録 (`bd_id` 付き) が含まれると起動時に未知の field として拒否されるため、downgrade 前に `service_sids` から EVPN の記録を取り除くか `state.json` を控えてください

`graceful_restart: true` で pin 済みの entry と link が残っている間、daemon が止まっている間は前回の program が前回の entry で転送を続けます。その間に別の VRF が同じ ifindex で作られると、起動して SID を消すまでは、その SID あての packet はその VRF に decap されます。

### operator の BGP 広告・MUP・local SR Policy

API から登録した次の BGP 制御状態は、`pin_maps` の有無にかかわらず `state.json` に保存します。

- `runtime_sr_policies`: `SrPolicyCreate` / `SrPolicyUpdate` で登録した local SR Policy (`advertise: true` の有無と route target を含む)。`SrPolicyDelete` で消えます
- `runtime_mup_routes`: `MupCreate` / `MupUpdate` で登録した local MUP 経路 (ISD / DSD / T1ST / T2ST)。`MupDelete` で消えます
- `runtime_bgp_routes`: `BgpRouteService` (`bgp advertise-vpn` / `advertise-unicast` / `advertise-sr-policy` / `advertise-evpn-*` / `advertise-mup`) で手動広告した経路。対応する `bgp withdraw*` で消えます

- 復元は `--bgp-enabled` で起動したときだけ行い、GoBGP speaker の起動と locator / VRF binding / cplane plugin の復元の後、BGP neighbor への接続 (`addBGPPeersThenListen`) の前に実行します。ピア接続直後の初回 Update / End-of-RIB より前にすべての経路が RIB へ載るので、再起動後も `sr-policy list` や `mup list`、`withdraw` / `delete` RPC がそのまま使えます
- `--bgp-enabled` なしで起動したときはこれらの field に触れず、記録をそのまま保持します
- RPC は、すべての entry を処理した後に `state.json` を 1 回だけ保存します。作成・更新 RPC は entry ごとに applier・GoBGP・メモリへ反映してから保存し、失敗したらその RPC のすべての entry の変更を新しいものから順にロールバックします。削除・withdraw RPC は記録をメモリから消して保存し、そのあとで経路を withdraw します。保存に失敗した場合は何も withdraw せず、経路を withdraw するはずだった entry と記録を消すはずだった entry ごとにエラーを返します
- client が request を取り消したり期限が過ぎたりすると、まだ処理していない entry は処理せず、そのことを示すエラーを返します。それまでに処理した entry は保存します。RPC の処理中、`MupService`、`SrPolicyService`、`BgpRouteService` の経路を変更するほかの RPC はその終わりを待ちます。一覧の RPC は待たず、それまでに処理した entry を表示します
- これらの field にこの版が知らないキーが含まれる場合、ほかの runtime record と同じく起動を拒否します
- 以前の版が書いた記録は起動時に整理します。T1ST を TEID ごとに保存していた版の記録は、戻せた記録のうちファイルで最後のものだけを戻し、それより前の記録を warning の log に出して消します。`teid_len` より後ろのビットだけが違う 2 つの T2ST も、同じく後ろの記録だけを戻します。`route_targets_from` を持たない MUP 経路は、保存した `route_targets` が binding の export RT と同じなら binding から取るものとして `state.json` を書き直します。固定したいときは route target を指定して `mup update` で送り直してください。この版が書く MUP 経路の記録はすべて `route_targets_from` を持つので、以前の版はこの版が書いた `state.json` で起動しません
- `next_hop` を指定しない `mup create` の経路は `bgp.global.next_hop` で広報し、その記録には next hop を保存しません。`bgp.global.next_hop` を変えて再起動すると新しい next hop で広報します。`mup list` の出力をそのまま `mup update` に送ると、表示された next hop で固定します
- ISD は SID Structure を、DSD は End.DT* の behavior を、SID を覆う SID function から取ります ([広報の wire format](srv6_bgp.md#広報の-wire-format))。`pin_maps.enabled: false` では `sid create` で作った SID function は再起動で消えるので、復元した経路は SID function を作り直すまで locator 由来の構造で出ます。SID function を作り直すと、その function から導いた値で経路を広報し直します

### runtime の BGP peer・policy・IRB

API から登録した BGP の peer と policy の状態、および IRB も、`pin_maps` の有無にかかわらず `state.json` に保存します。

- `runtime_bgp_peers`、`runtime_bgp_peer_groups`、`runtime_bgp_dynamic_neighbors`: `PeerAdd` / `PeerUpdate`、`PeerGroupPut`、`DynamicNeighborAdd` で追加した peer、peer group、dynamic neighbor の範囲。admin state も含みます。`PeerDelete`、`PeerGroupDelete`、`DynamicNeighborDelete` で消えます。認証は参照 (`file:` / `env:`) として保存し、secret そのものは保存しません
- `runtime_tcp_ao_keychains`: `TcpAoKeychainPut` で登録した TCP-AO keychain と、その master key への参照
- `runtime_bgp_defined_sets`、`runtime_bgp_policies`、`runtime_bgp_policy_assignments`: `BgpPolicyService` で登録した defined set、route policy、policy assignment
- `irbs`: `VrfIrbAttach` で bridge domain に付けた IRB (L3 VRF、anycast gateway の MAC とアドレス、mode、ARP / ND suppression)

- BGP の記録は `--bgp-enabled` で起動したときだけ、GoBGP speaker の起動後、listen の前に復元します。順序は defined set、policy、policy assignment、続いて keychain、peer group、peer、dynamic neighbor の範囲です。`--bgp-enabled` なしで起動したときは、これらの field をそのまま保持します。IRB は毎回の起動で、使う bridge と VRF の後に復元します
- config file が同じ名前、アドレス、prefix で宣言するようになったものは config から取り、保存済みの記録は警告を出して消します
- 使えない記録があると起動を拒否します。この版が知らないキー、parse できない値、この起動で組み込む記録の解決できない認証の参照、設定できない IRB です。keychain が `send_id` を持たない peer を保存する変更は API が拒否します
- 保存した peer、peer group、dynamic neighbor の範囲が、この起動に無いもの (peer group、keychain や `send_id`、family、policy、合わなくなった認証や import の保護) を挙げているときは、起動を拒否せずにその記録を外し、記録ごとに warning を 1 つ出します。記録は `state.json` に残り、挙げるものがある最初の起動で加わります。それまでは `list` が `pending` と理由を示し、削除はできます。pending の peer のアドレスは、administratively down の neighbor として GoBGP に登録し、dynamic neighbor の範囲に取られません
- この起動に無い defined set や family を挙げる保存した policy と、無い policy や pending の policy を挙げる保存した policy assignment も、組み込まずに記録ごとに warning を 1 つ出します。記録は残り、`list` が `pending` と理由を示します。pending の assignment は、保存した default action が accept でも何も通しません。peer のアドレスを対象とする pending の assignment は、そのアドレスを閉じたまま保持し、`vinbero bgp peer list` がその assignment を理由として示します
- pending の peer を削除して登録し直す場合は、**先に接続相手を止めるか、そのアドレスを含む dynamic neighbor の範囲をすべて削除してください**。範囲が残っていると、削除から再登録までの間に接続を再試行した相手をその範囲が取り込みます。API で追加した範囲は `vinbero bgp dynamic-neighbor delete` で削除し、config file で宣言した範囲はファイルから削除して vinberod を再起動します。手順は次のとおりです
  1. そのアドレスで pending の assignment をそれぞれ設定するか削除します (`vinbero bgp policy assign set` または `delete`)。両方向とも pending でなくなると、assignment による保持が解けます
  2. pending の peer 自身によるアドレスの保持は続いています。その peer を削除し、必要なら登録し直してから、接続相手の動作を再開するか範囲を元に戻します
- runtime の peer への RPC が失敗したときは、GoBGP も記録の内容に戻します。失敗した `PeerAdd` は peer を GoBGP から消し直し、失敗した `PeerUpdate` は前の設定を、失敗した `PeerEnable` / `PeerDisable` は前の admin state を戻します。戻すのにも失敗したときはエラーを log に出します
- policy assignment の変更の後の soft reset が失敗した場合、変更そのものは効いているので保存し、RPC は reset のエラーを返します。reset は `vinbero bgp peer reset --neighbor <peer> --direction soft-in` (または `soft-out`) でやり直してください
- `do_soft_reset_in` を付けた `PeerUpdate` は、更新が inbound の soft reset を要するときにその reset も行い、`needs_soft_reset_in: false` を返します。付けなければ reset は行わず、`needs_soft_reset_in` で要否を返します。outbound 側はどの更新でも reset しません。更新で peer の export policy が変わったときは、`vinbero bgp peer reset --neighbor <peer> --direction soft-out` をしてはじめて広告済みの経路を評価し直します
- これらの field より古い vinberod (v0.1.1 以前) は、これらを読まず、次に `state.json` を書くときに消します。downgrade の前に `state.json` の写しを取ってください
- `runtime_bgp_peers` の記録に `passive_set`、`ebgp_multihop_set`、`add_paths_receive_set` のいずれかがあると、前の版の vinberod は起動しません。downgrade の前に vinberod を止め、`state.json` の写しを取ってから、記録からこれらのキーを取り除いてください。前の版では `passive: false` と `ebgp_multihop: 0` は peer group の設定を引き継ぎ、ADD-PATH receive は `families` を省略したときだけ引き継ぐため、該当する peer の設定を確認してください

### 1 つの host で複数の vinberod

1 つの host で複数の vinberod を動かすときは、`settings.state_path` をそれぞれ別にし、`settings.pin_maps.path` と `settings.cplane_plugins.path` も別にします。`pin_maps` を無効にしていても、起動時にこの path の下の `links/` に残った link を外し (`graceful_restart` が無効のとき)、そこに pin された制御 map を消すためです ([`pin_maps.enabled: false`](#pin_mapsenabled-false-default))。同じ file を共有すると、ほかの daemon の回線を自分の interface と照合して消し、ほかの daemon の locator、Ethernet Segment、policy を自分のものとして戻します (examples は daemon ごとに別の file を使います)。XDP / TC plugin の記録は state file と同じ directory の `xdp-plugins/` に置くので、plugin を登録する daemon では `settings.state_path` の directory も分けます。`xdp-plugins/` と cplane store の directory には lock を取りません。

vinberod は起動の最初に、state file (隣の `<state_path>.lock` を使います) と pin の directory に排他 lock (`flock`) を取り、process が終わるまで持ちます。state file は directory の symbolic link をたどった先の directory にある entry、pin の directory は `..` などを整理した path で lock するので、同じ file や directory を別の書き方で指定しても同じ lock になります。state file そのものが symbolic link だと、最初の保存がその link を普通の file で置き換えるので、link の先ではなくその entry を lock します。ほかの vinberod がどちらかを使っていれば、何も読み書きせずに起動を止めます。共有したまま 2 つ目を起動すると、動いている daemon の pin した link を外し、pin した map から BGP の entry を消してから attach に失敗して終わり、動いている daemon は消えた entry を書き直さないためです。

```text
another vinberod is running with the state file /var/lib/vinbero/state.json: give each vinberod on a host its own settings.state_path
```

pin の directory は、`pin_maps` の有無にかかわらず作ってから lock します。無効でも起動のたびに、前回の起動が残した link と制御 map の pin をそこから外すためです。`pin_maps` が無効で作れない (bpffs が無い) ときは、state file だけを lock します。

state file の directory に書けない (read-only、空きが無い、権限が無い) ときも起動は続けます。lock file が既にあればそれを lock し、lock できなければ起動を止めます。lock file が無ければ warning を出して pin の directory だけを lock します。この場合、後で directory に書けるようになっても、起動し直すまで state file は lock されません。

BGP の `ipv6_unicast` を受信する vinberod の netns では、BGP を有効にした別の vinberod を動かしません。kernel に書いた経路がどの vinberod のものかは区別できず、一方の起動や停止で他方の経路が消えるためです ([IPv6 unicast の経路](srv6_bgp.md#ipv6-unicast-の経路))。

## BPF map: in-memory vs pinned

SRv6 制御状態 (`sid_function_map`, `sid_aux_map`, `headend_*_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `dx2v_map`, `sr_policy_map`, `ecmp_group_map`, `ecmp_path_map`, `ecmp_group_owner_map`) は daemon が所有する eBPF map です。`settings.pin_maps.enabled` で挙動が切り替わります。

### `pin_maps.enabled: false` (default)

- **daemon 終了 = map 消滅 = データ消滅**。次回起動時は空の map でスタートし、既存エントリの引き継ぎは一切ありません。クライアント側 (API caller) が残りの状態を保持している前提です
- SID の保留 (`settings.sid_hold_time_sec`) も daemon の終了で終わり、次の起動は 1 つも見つけません。保留時間を設定していれば、vinberod は起動時に warning を出します ([configuration.md](configuration.md#settingssid_hold_time_sec))
- 以前に `pin_maps.enabled: true` で動いた起動が `pin_maps.path` に pin したまま残した制御 map (`pinnedControlMaps`、`pinnedRebuiltMaps`、`sid_function_ident_map`) は、起動を終えた時点 (RPC server が listen した時点) で消して log に出す。この起動が変えた内容はその pin に届かないので、残すと後で `pin_maps.enabled: true` にした起動が、この間に消した entry も含めて前の状態を取り戻してしまうためです。起動を終える前に失敗した起動は pin を残すので、その後で `pin_maps.enabled: true` に戻せば pin した状態を引き継ぎます (前の起動の link は、次に述べるとおりそれでも外します)。`links/` の link は起動の最初に外します ([graceful restart](#graceful-restart))。外せなかった link の program は、load されたときの map を使い続けます。消せない pin があっても daemon は止めません。warning が path を示すので、`pin_maps` を有効に戻す前にその pin を手で消してください

大量の SID を扱う運用では外部 DB / etcd / Kubernetes CRD 等に正本を置き、daemon 起動時に一括再投入する "external SoT" モデルが向きます。

### `pin_maps.enabled: true`

cilium/ebpf の `PinByName` で、対象の制御 map (`pkg/bpf/bpf.go` の `pinnedControlMaps`) を `<path>/<map_name>` に pin します (`path` はデフォルト `/sys/fs/bpf/vinbero` で、設定した値をそのまま使います)。絶対 path なら `/sys/fs/bpf/vinbero/sid_function_map` のようになり、相対 path は vinberod の working directory からの path になります。その場所が bpffs でなければ、pin に失敗して load がエラーになります。

`esi_map` と `esi_peer_map` (`pinnedRebuiltMaps`) も同じように pin します。中身は graceful restart 以外の起動のたびに組み立て直すので ([Ethernet Segment](#ethernet-segment))、[互換条件](#pin-の互換条件) を満たさない pin は、起動を止めずに警告を出して消し、map を新しく作ります。

- **daemon 起動時**: pin dir に map が無ければ新規作成して pin、既にあれば [互換条件](#pin-の互換条件) を確かめて既存 map を reuse します
- **daemon 終了時**: ユーザ側 FD は閉じますが、bpffs の pin が FD を保持しているため **kernel map は生き残ります**
- **daemon 再起動**: 同じ pin dir を指定すれば、前回書き込んだエントリは全部見えます

```yaml
settings:
  pin_maps:
    enabled: true
    path: /sys/fs/bpf/vinbero
```

前提: `/sys/fs/bpf` が bpffs でマウントされていること (`mount -t bpf bpf /sys/fs/bpf/`)。netns 内で動かす場合はその netns の mount namespace でも同様にマウントが必要です。

### pin しない map

以下は永続化対象外です。

- `stats_map`, `slot_stats_*` (5 本): カウンタは再起動でリセットするのが自然です
- `scratch_map`, `tailcall_ctx_map`: per-CPU の ephemeral 一時領域です
- `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `service_return_progs` (PROG_ARRAY): プログラム FD が毎回異なるので、次の process が引き継ぐ形では pin しません。`graceful_restart` では、attach したまま残る program のために、5 つとも load ごとの名前で pin します ([XDP program の attach](#xdp-program-の-attach))
- `ecmp_live_map`: prober の生死判定は意図的に pin しません。restart 前の古い判定が path を blackhole しないよう、prober が再登録するまでは miss = 全 path live に倒します
- `local_prefix_v4_map`, `local_prefix_v6_map`: VRF の connected prefix と自分のアドレスは、起動のたびに program の attach (graceful restart では device の引き継ぎ) の前に kernel の table から読み直します ([vrf.md](vrf.md#connected-prefix-と自分のアドレス))

### in-memory の採番と pin された参照

pin されるのは map だけで、control plane 側の採番状態は再起動で消えます。`sr_policy_map` の policy_id は applier が in-memory に採番しますが、その id を参照する `headend_*_map` のエントリは pin で生き残ります。0 から採番し直すと、生き残ったエントリが指す id を新しい policy に割り当ててしまい、その prefix が無関係な policy の transport SID list に steer されます。そこで applier は起動時に `HighestSRPolicyIDInUse` で、pin された状態がまだ参照している最大の policy_id を調べ、その上から採番を再開します。参照元は `sr_policy_map` の key、`headend_v4/v6_map` のエントリ、`ecmp_path_map` の path が持つ policy_id です。policy が withdraw 済みで `sr_policy_map` に entry が無くても、headend 側が id を指したままなら再利用は危険です。

`graceful_restart` なしでは、生き残った id は使い切りで、対応する policy が再広告されると新しい id を取ります。`graceful_restart` では {color, endpoint} と policy_id の対応を `state.json` に保存し、再び受け取った policy は保存した id を取り戻します。

`--bgp-enabled` で `graceful_restart` なしの起動では、前回の `sr_policy_map` の entry を BGP の applier を作るときに消します。`headend_v4/v6_map` の trigger か `ecmp_path_map` の path がまだ指している entry は使われているので残し、消せなかった entry は [書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行) の仕組みで消し直します。`graceful_restart` では entry を掃除まで残します ([graceful restart](#graceful-restart))。

### pin の互換条件

起動時に pin dir に同じ名前の map があると、Vinbero はそれを使う前に、この build が宣言する map と次の 5 点が一致するかを確かめます。

- map の型
- key のサイズ
- value のサイズ
- `max_entries`
- flags

これらは BPF map の作成後に変えられないため、1 つでも違えば load は失敗し、daemon は起動しません。pin された map を自動で削除したり、entry を別の layout に変換したりはしません。例外は flags のうち `BPF_F_RDONLY_PROG` の有無だけが違う場合で、[`BPF_F_RDONLY_PROG` への移行](#bpf_f_rdonly_prog-への移行) のとおり起動時に作り直します。もう 1 つの例外は `esi_map` と `esi_peer_map` で、pin を消して map を新しく作ります。エラーには合わない map の名前と pin dir、cilium/ebpf が報告する差分 (例: `KeySize: 8 changed to 12`) が出ます。

```text
pinned maps in /sys/fs/bpf/vinbero do not match this build (headend_v4_map, headend_v4_owner_map): rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): ...
```

key のサイズも互換条件に含まれます。たとえば `headend_v4_map` / `headend_v6_map` とそれぞれの owner map の key は `{prefixlen, vrf_id, prefix}` で、IPv4 が 12 byte、IPv6 が 24 byte です (layout は [plugin-sdk.md](plugin-sdk.md#headend-map-の-key) を参照)。key の layout が違う build で作られた pin は、本体と owner map のどちらも key サイズの不一致で拒否されます。本体だけを消しても起動は直りません。

不一致になる典型は次のとおりです。

- `settings.entries.*.capacity` を変えた (`max_entries` が変わる)
- map の key か value の struct layout が違う Vinbero に入れ替えた。plugin SDK の `VINBERO_SDK_VERSION` が BREAKING として上がる版がこれにあたります
- map 名が変わった (古い pin は使われずに残ります)

pin した map をそのまま使って、headend の `paths` に対応していない版に戻す場合は、**先に `paths` を宣言する plugin をすべて登録解除してください**。plugin ごとに `vinbero plugin cplane unregister --name <name>` を実行し、成功を確認してから vinberod を停止します。古い data plane は主経路と予備経路を区別しないため、主経路が正常でも予備経路にトラフィックを送ることがあります。

### pin した map の作り直し

誤って capacity を変えた場合は、まず元の値に戻してください。map を作り直すと、**転送が中断し**、SID、headend、owner、SR Policy、ECMP group など、pin していた制御状態がすべて消えます。作業時間を確保してトラフィックをほかの経路に移し、入れ直す entry と plugin の宣言を用意してください。

1. この instance が使う設定ファイルで、元の値を控えてから `settings.graceful_restart.enabled` と `settings.graceful_restart.long_lived.enabled` を両方とも手で `false` に変えます。long-lived graceful restart だけが有効なままだと、link を外す前に設定の検査で止まります。`settings.pin_maps.path` は前回使った値のままにします
2. 自動で再起動しないようにし、この instance がまだ動いていれば停止します。動いたままでは、別の process を起動しても lock を取れず、link を外せません。`<settings.pin_maps.path>/links/` にある XDP と TCX の pin ごとに `bpftool link show pinned <path>` で前回の link ID を控えます。変更した設定ファイルで `vinberod` を一度起動します。起動時に pin の互換性を調べる前に、前回の XDP と TCX の link を外す処理が走ります。link が外れると前回の program による転送が止まります。その後、pin の不一致で起動に失敗することがあります
3. `<settings.pin_maps.path>/links/` に前回の `xdp_*` と `tcx_*` の pin が残っておらず、`bpftool link show` にも前回の link が出てこないことを確認します。link の取り外しや前の世代の解放に失敗した記録が log にないかも調べます。確認できないときやエラーがあるときは、**ディレクトリを消さずに**原因を取り除いてください。起動に失敗しただけでは link が外れたかどうかは分かりません
4. 自動再起動を無効にしたまま、一時的に起動した `vinberod` を止めます。graceful restart が無効でも、この起動で BUM の map を pin することがあります。停止時の log で解放に失敗していないか調べ、`links/progs/<id>/bum_flood_map` の pin が残っていないことを確認します。解放に失敗したときや pin が残っているときは、ここで作業を中断し、次の起動で掃除をやり直せるようにディレクトリを残します
5. `settings.pin_maps.path` が指すディレクトリがこの instance 専用であることを確認し、そのディレクトリだけを削除します
6. 2 つの設定と自動再起動の設定を元に戻し、運用する設定で `vinberod` を起動します。RPC や `vinbero` で入れた entry と plugin の宣言を入れ直してください。BGP 由来の entry は session が上がって経路を受け直すと戻ります

### BD peer の index

`bd_peer_map` の index は範囲ごとに役割が決まっています (0〜31 が flood slot、32〜63 が Ethernet Segment の peer、64〜127 が RT2 などの unicast だけの peer。[bum_mode.md](bum_mode.md#flood-slot-と-bd-の-node-数))。key と value の形は同じなので、[互換条件](#pin-の互換条件) では違いを検出できません。そこで起動時、XDP の attach の前に次を行います。

flood slot と RT2 の peer が 0〜7 を共有し、Ethernet Segment の peer を 8〜39 に置く配置で書かれた pin も、同じ手順で扱います。その配置の Ethernet Segment の peer は ECMP group を持ちます (`HEADEND_FLAG_FLOOD_EXCLUDE` も立っています)。

1. BGP を有効にした起動では、BGP の applier が書いた EVPN の FDB と peer を消します (index に関係なく owner で判断します。前回の起動と `bgp.global.local_asn` が違えば、前回の ASN の applier の分も消します)。BGP を無効にした起動でも、BGP の applier の owner を持つ entry が残っていれば、どの ASN の分も消します。あわせて、Ethernet Segment の peer の範囲 (32〜63) から owner の無い peer とそれを指す FDB を消します。8〜31 では、ECMP group を持つ peer だけを同じ規則で消し、ほかの peer は flood slot の peer として残します。消した peer を指していた学習済みの MAC (owner が無く static でない remote の FDB) も消します。`graceful_restart` を有効にして BGP を有効にした起動では、同じ ASN の applier の entry を掃除まで残します ([graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry))
2. BGP の有無にかかわらず、flood slot (0〜31) に ECMP group を持つ peer が残っていれば、起動を拒否します。BGP の applier 以外の owner を持つ peer や、推測では消さない peer がこれにあたります。エラーには BD、index、group、owner が並びます

```text
the pinned bridge-domain maps hold Ethernet Segment peers in the flood [0, 32) range (1 in all): peer {bd 300, index 10} with ECMP group 81 (no owner). ...
```

owner の無い peer なら、BGP を有効にして起動すると 1 の規則で消えます。それ以外は [pin した map の作り直し](#pin-した-map-の作り直し) の手順に従ってください。operator の peer (`vinbero peer create`) と plugin の flood peer は、どの slot にあっても flood slot のまま使われ続けます。

flood slot の集合を持つ map (`bd_flood_slots_map`、`bum_slots_map`) は pin しません。起動時に `bd_peer_map` と devmap の組み立てから作り直します。

### Aux index の allocator recovery

pin 有効時は特に重要なメカニズムです (`pkg/bpf/maps.go::RecoverAuxIndices`)。

`aux_owner_map` (BPF ARRAY map) は `sid_aux_map` と同じ keyspace で、各 index に owner タグ (`builtin:v1` か `plugin:v1:<mapType>:<slot>`) を持ちます。`pinnedControlMaps` の一員として pin されます。起動時は `aux_owner_map` を iterate して owner を再構築します。SID に bind されていない独立 aux も復元されるため、独立 aux も daemon 再起動を跨いで生存します。

builtin の action (`EndpointPluginBase` 未満) を持つ `sid_function_map` の entry が参照する aux index に、`builtin` の owner タグが付いているかを確かめます。付いていない index が 1 つでもあれば起動を拒否します。builtin の action を持つ entry の aux は必ず vinberod が割り当て、割り当てる前に `aux_owner_map` に owner タグを書きます。タグが無いのは、`aux_owner_map` からタグが失われたときか、SID が参照している plugin の aux を解放できた以前の版のあとです。plugin の範囲の action を持つ entry は確かめません。action から aux の owner が分からないためです。

plugin の範囲の entry が、タグの無い index や、ほかの entry も参照している `builtin` の index を参照していることがあります。このような index は `reserved` の所有として復元します。空きに戻すと別の SID に渡り、元の SID を削除したときにその SID の aux が消えるためです。`reserved` の index は SID の削除でも `vinbero plugin aux free` や `purge` でも解放せず、`aux_owner_map` にも書きません。起動のたびに entry から決め直すので、参照する SID がすべて無くなった後の最初の起動で空きに戻ります。`vinbero plugin aux list` では owner が `reserved` と表示されます。`reserved` の index の数だけ空きが減るので、`sid_function` の capacity に余裕が無い node では、起動の途中で SID を作れずに失敗することがあります。この失敗は RPC server の起動より前に起きるので、RPC では SID を削除できません。設定にある SID を減らして起動し、`reserved` の index を参照している plugin の範囲の SID を削除してから、設定を戻して vinberod を起動し直してください。設定から外せる SID が無いときは、[pin した map の作り直し](#pin-した-map-の作り直し) の手順に従ってください。

拒否したときのエラーは次のとおりです。

```text
initialize vinbero: pinned maps in /sys/fs/bpf/vinbero are not usable by this build: rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): aux_owner_map lacks the builtin owner tag of aux indices that SID entries refer to (3 entries)
```

[pin した map の作り直し](#pin-した-map-の作り直し) の手順に従ってください。この拒否に当たるのは、`aux_owner_map` の pin だけを手で消したときか、owner タグが読めなくなったときです。`aux_owner_map` を持たない版の pin dir は headend map の key の大きさが違うので、この確認より前に [pin の互換条件](#pin-の互換条件) で拒否されます。pin 無効時は map が毎回空から始まるので、owner も aux を参照する entry も無い状態で起動します。

owner タグの format は `pkg/bpf/maps.go::AuxOwnerVersion` で版数管理しており、`ParseAuxOwnerTag` は legacy の unversioned format (`plugin:endpoint:32` / `builtin`) と v1 の versioned format (`plugin:v1:endpoint:32` / `builtin:v1`) の両方を受け付けます。

`PluginUnregister` は PROG_ARRAY slot と server の registry エントリを消すだけで、**その slot が所有していた aux index の自動解放は行いません**。解放は operator が `PluginAuxPurge` で明示的に行います。purge するまでは、同じ slot に登録し直した plugin が前回の aux を引き継ぎます。サーバ側ではこの状態を検知すると `plugin slot unregistered with live aux entries` の warn ログを出します。取り残した index は `vinbero plugin aux list --map-type <mt> --slot <n> --match-slot` で列挙し、`vinbero plugin aux purge --map-type <mt> --slot <n>` でまとめて解放します。SID が参照している index は、どちらの経路でも解放できません。`vinbero plugin aux free` は参照している SID の prefix を示して `FailedPrecondition` を返し、`vinbero plugin aux purge` はその index を残して、残した index を応答の `in_use_indices` で知らせます。その SID を削除してから、もう一度実行してください。残した index は元の slot の所有のままなので、その slot に plugin を登録し直すと、新しい plugin がその aux を読み書きでき、その slot を action に持つ SID もその aux のまま新しい plugin で動きます。

## XDP program の attach

XDP と TC (TCX) の program は bpf_link で attach します。

- 既定 (`graceful_restart` 無効): link は pin しません。daemon の正常終了では `Close()` で外し、異常終了 (OOM kill / SIGKILL 等) では kernel が fd を閉じて外します。起動すると `internal.devices` と state の device に attach し直すので、停止から attach までの間、この node を通る転送は止まります
- `settings.graceful_restart.enabled`: link を `<pin_maps.path>/links/` に pin します (`xdp_<ifindex>_<mode>`、`tcx_<ifindex>`)。daemon が止まっても (crash でも) link は attach したまま残り、program は前回の process が load した map (pin した map と、前回の process の pin しない map) で転送を続けます。tail call の table を pin できないときは link も pin せず、`graceful restart: the data plane detaches when vinberod stops` の warning を出します。その起動の停止で data plane が外れます
  - tail call の table (PROG_ARRAY) も、load ごとに `links/progs/<XDP の entry program の id>/` に pin します。kernel は PROG_ARRAY の最後の user reference が閉じると中身を空にするので、pin しないと、process が終わった時点で attach したままの program の tail call がすべて失敗します。xdp モードの BUM では同じ場所に `bum_flood_map` も pin します (`pin_maps` だけでも pin します。[bum_mode.md](bum_mode.md#要件と制約))。`pin_maps` では `esi_map` と `esi_peer_map` もここに pin します
  - 次の daemon は attach の段で、interface の ifindex と XDP の mode が同じ pin を引き継ぎます。program はまだ前回のものです。ifindex が違う pin (interface を作り直した) と mode の違う pin は外してから attach し直すので、その device だけ短く止まります
  - その device の pin が読めない (load できない) と、その device の attach は失敗します。新しい TCX の link を足すと前回の program と 2 つ並んで動き、XDP は前回の link の下に attach できないためです。引き継いだ XDP の link は前回のまま pin して残すので、前回の program が転送を続けます。pin を消すと attach し直せます
  - attach を終えた device の XDP と TCX の link は、2 つとも pin するか、どちらも pin しないかのどちらかです。片方の pin に失敗した device はもう片方の pin も外し、daemon の停止で 2 つとも外れます
  - attach と pin は TCX、XDP の順で、新しい XDP の link は TCX の link を pin できたときだけ pin します。2 つの pin の間で daemon が止まると、TCX の link だけが pin されて残ります。その interface では次の起動まで XDP が動かず、パケットは kernel が転送します。次の daemon はその TCX の link を引き継ぎ、XDP の link をすぐに attach して pin します
  - 引き継いだ TCX の link の隣に新しい XDP の link を attach するときは、先に TCX の link の program を自分の program に差し替えます。差し替えに失敗した TCX の link は外して attach し直します
  - 起動の最後 (BGP の runtime、plugin、exporter の起動の後、RPC server の起動の前) に、引き継いだ link の program を自分の program に差し替えます (`bpf_link_update`)。差し替えは atomic で、program の無い瞬間はありません。この時点で、自分の program が読む pin しない map は書き終わっています。pin した `esi_map` と `esi_peer_map` は前回の run の DF と member を保ち、最初の EVPN の End-of-RIB か restart の掃除で保持が終わるまで、それで転送します ([Ethernet Segment](#ethernet-segment))。prober の `ecmp_live_map` だけは空なので、prober の判定がそろうまで (既定で 300 ms) すべての path を生きているとみなします。差し替えは TC、XDP の順です
  - state の device を attach し直した後、どの device にも引き継がれなかった pin を外します (config から外した device、state から外れた device、attach し直せなかった device)。`DeviceDetach` と interface の消滅でも pin を外します
  - BUM のコピーを通す copy device (`vinbero-bum`、[fdb_vrf.md](fdb_vrf.md#bum転送)) の TCX の link も `tcx_<ifindex>` に pin し、同じように引き継ぎます。copy device は停止しても削除しません。差し替えは、どの device の link よりも先に行います。copy device の link を pin できないときは copy device を使わず、コピーを入力ポートへ戻します
  - pin した tail call の table のうち、pin した XDP の link がどれも使っていない load の分は、次の起動が外します
  - 差し替えの後、前の世代の pin を外します。`bum_flood_map` は外す前に空にして、flood devmap と egress program の参照の輪を切ります
  - 差し替えるまで、前回の program の stats と FDB 学習の event は前回の map に入り、捨てられます。登録した XDP plugin は起動の初めに今回の program の PROG_ARRAY にも load し直すので、差し替えの前後で plugin の slot は空になりません ([Plugin 登録](#plugin-登録))
  - daemon が戻らないと、program は前回の状態のまま動き続けます。外すには、[pin した map の作り直し](#pin-した-map-の作り直し) の手順 1〜4 に従い、一時的に起動した daemon も止めます。`links/` の pin を手で消しても外れますが、xdp モードの BUM では `links/progs/<id>/bum_flood_map` を空にしないまま消すことになり、その load の map と program が host の再起動まで残ります ([bum_mode.md](bum_mode.md#要件と制約))
  - `pin_maps.path` を変えて起動すると、前の path の link が残り、attach に失敗します。変更前に前の path で同じ手順を実行します
- 別のプロセスが XDP を attach していると、attach は失敗します。`ip link set dev <iface> xdp off` で外してから起動します

`vinbero device attach` で実行時に attach した device は `state.json` の `devices` に記録され、次の起動で attach し直されます。interface が消えている entry は起動を止めずに捨てます。詳細は [device_attach.md](device_attach.md) を参照してください。

## controller に割り当てた XDP program の map

daemon の再起動後も XDP program の map を使い続けるには `pin_maps` を有効にします。pin 名で slot、map、controller と map の形を識別します。map の権限を与えた登録には manifest version 8 以上が必要です。store は登録内容に応じて、必要な version のうち最も新しいものを使います。再起動後も宣言の逆順に entry を消せるように、`xdp-plugins/<controller>.map-order` に map の順序と quota を記録します。書き込んだ entry は kernel の map だけに残ります。pin しない場合は controller が入力から表を作り直します。

graceful restart の間、host は既存の key と値を保留します。新しい key はすぐに追加し、保留した key の変更は控えておきます。再起動の判定後に始めた replay が完了してその map の宣言が届くか、判定から 5 秒たつか、早い方で保留を解きます。controller を差し替えても保留は引き継ぎます。権限を取り消したときや STRICT で入力を失ったときは保留した entry も消します。引継ぎや再起動の間は前の entry も残るため、書き込まれた件数が新しい宣言の quota を一時的に超えることがあります。この間にもう一度再起動しても保留は続きます。quota を引き下げて収まらなくなったときは保留を解きます。graceful restart が無効なら、map ごとに最初の宣言で直ちに entry を入れ替えます。宣言が届かない map の entry は引継ぎの期限に消します。

pin を無効にして起動に成功すると、controller の古い map の pin を消します。`MAP` に対応していない版に戻すときは、今の daemon が entry と pin を消せるうちに controller の登録を解除してください ([downgrade の前に](#downgrade-の前に))。

## plugin の SR Policy candidate

SR Policy の権限を与えた登録には manifest version 5 以上、probe の宛先を許可した登録には version 6 以上が必要です。store は登録内容に応じて、必要な version のうち最も新しいものを使います。host は設定済みの candidate が変わるたびに保存します。graceful restart で書き込みに失敗しても、保留が解けるか権限を取り消すまで、有効な candidate は保存したままにします。quota を引き下げて保存した集合が収まらなくなった場合、形式が不正な場合、または scope の外にある場合、host はその集合の復元を見送り、plugin を起動します。plugin は新しい集合を宣言できます。

graceful restart では、古い policy ID を掃除する前に、有効な candidate を SR Policy の table に戻します。復元した key の変更は、再起動の判定後に始めた replay で完全な宣言を受け取るか、判定から 5 秒が過ぎるまで保留します。table と保存する集合の両方に空きがあれば、新しい key はすぐに追加できます。保存する集合の上限は plugin ごとに 1,024 件で、復元時に書き込みを待っている key も数えます。新旧の key が同時に残る間は、設定済みの件数が plugin ごとの quota を一時的に超えることがあります。この間にもう一度再起動しても、quota が同じなら新旧の key をともに復元できます。登録し直しても新しい scope 内の key は保留を引き継ぎます。権限の取り消しや登録の解除では、すぐに candidate を撤去し、失敗すればエラーを返します。

## Plugin 登録

`vinbero plugin register` で登録したカスタム BPF plugin は、PROG_ARRAY (`sid_endpoint_progs`、`headend_v4_progs`、`headend_v6_progs`、`headend_l2_progs`) の slot に入ります。PROG_ARRAY は load ごとに作り直すので (次の process が引き継ぐ形では pin しません。`graceful_restart` で load ごとに pin するのは、attach したまま残る前回の program のためです)、新しい daemon の slot は空から始まります。

- 登録が成功すると、daemon は登録の内容 (map の種類、slot、プログラム名、ELF とその sha256) を state file と同じ directory の `xdp-plugins/<map の種類>-<slot>.json` に記録します (`pkg/server/plugin_record.go`)。同じ slot に登録し直すと記録も置き換わり、`plugin unregister` で消えます
- 起動のたびに、記録した ELF を同じ slot に、RPC の登録と同じ経路 (検証、定数、共有 map との結び付け) で load し直します。device の attach、cplane plugin の restore、`graceful_restart` での program の差し替えのどれよりも前です。`graceful_restart` を有効にしていない起動でも同じです。再起動の前と同じ program かどうかは、slot の番号と記録した sha256 で決まります (kernel が付ける program の id は変わります)
- 記録が読めない、sha256 が合わない、load に失敗した (kernel の更新や SDK の BREAKING な変更で verifier が拒否した、など) 場合は、log に warning を出し、その slot は空のままにします。記録は残すので次の起動でもう一度試します。要らなくなった記録は `plugin unregister` で消せます (slot が空なので `NOT_FOUND` を返しますが、記録は消えます)
- 次の起動が slot に load するのは、登録の RPC が返った時点でその slot にある program か、何も load しないかのどちらかです。そのために記録は 2 段階で書き、program を slot に入れる前に未完了の印を付けた記録を書き、入れた後で完了に書き換えます。起動時は完了した記録だけを load し直し、未完了の記録は log に error を出して、その slot を空のままにします
- 記録を書く前に、kernel を使わずにできる検査 (要求の内容、slot の範囲、ELF の読み込み、plugin の検査、定数) を済ませます。ELF が壊れている登録は、記録に触れずに invalid argument で断ります。途中で失敗した場合は前の記録を書き戻し、書き戻しにも失敗した場合は未完了の記録が残って次の起動でその slot を空のままにします
- cplane plugin が戻らなくても、記録した XDP plugin は load し直します。cplane plugin が宣言し直さない SID は未確認のままなので、その SID を使う VRF の経路は広報しません。decap の grant も書かないので、DecapVRF の SID では plugin から End.DT への受け渡しが落ちます
- plugin が持つ map のうち controller に割り当てていないもの (counter など) は、load し直すと空から始まります。独立 aux の扱いは [plugin-sdk.md](plugin-sdk.md) を参照してください

## Stats 値

- `stats_map` / `slot_stats_*` は PERCPU_ARRAY で in-memory です
- daemon 再起動でリセットします (`vinbero stats reset` / `stats slot reset` 相当)
- 長期集計は外部 metrics 基盤 (Prometheus 等) にエクスポートして保持する設計を想定しています

## 一括削除 (`vinbero ... flush`)

pin 有効で運用すると「全部一旦クリアしたい」場面が出ます。次の 7 つのコマンドには `flush` サブコマンドがあり、**`--yes` フラグ必須**でエントリをまとめて削除できます (`--yes=false` は何も削除せずエラー終了)。`vrf` など、ほかのコマンドにはありません。`hl2` と `vt` 以外の flush は、BGP や plugin が書いたエントリを残します (`hl2` と `vt` のエントリには owner の記録がありません)。`--yes false --bd-id 100` のようにフラグ以外の余分な語がある場合も、何も削除せずエラー終了します。

```bash
vinbero sid flush --yes              # SID function + aux
vinbero hv4 flush --yes --all-vrfs   # L3 Headend v4 (--all-vrfs を省略すると global VRF だけ)
vinbero hv6 flush --yes --all-vrfs   # L3 Headend v6 (同上)
vinbero hl2 flush --yes              # L2 Headend
vinbero peer flush --yes --bd-id 100 # 部分フラッシュ (BD 単位)
vinbero fdb flush --yes --keep-static # 動的学習だけ消す
vinbero vt flush --yes --table-id 5  # 部分フラッシュ (table 単位)
```

`sid flush` はサーバ側で `sid_function_map` を iterate → 1 件ずつ `Delete` + aux 解放という流れです。ほかの flush もそれぞれの map から消します。`pin_maps.enabled: true` の場合、削除結果は kernel map に即反映されるので、**消したエントリは pin した map からは戻りません**。ただし動的学習の FDB エントリは、Linux bridge に MAC が残っていれば、次回起動時に bridge から学習し直すことがあります。rm -rf で pin dir を吹き飛ばすより、schema を保ったまま state だけクリアしたいときに使えます。

### `BPF_F_RDONLY_PROG` への移行

control plane だけが書く map は `BPF_F_RDONLY_PROG` 付きで作ります ([plugin-sdk.md](plugin-sdk.md#kernel-が拒否する-ro-map))。この flag が無かった build が pin した map は、flags が違うので本来は引き継げません。vinberod は load の前に、pin dir の制御 map のうち 1 つでも違いがこの flag だけのものがあれば、pin されている制御 map をすべて作り直します。この build の flag で新しい map を作り、古い map の entry を写し、新しい map を古い pin の名前に rename で置き換えます (途中で止まっても、map ごとに古い pin か新しい pin のどちらかが残り、次の起動がもう一度すべてを作り直します)。作り直した map の名前は log に 1 行出ます (`recreated maps an earlier build pinned with BPF_F_RDONLY_PROG`)。容量など、flag 以外にも違いがある pin が 1 つでもあれば何も作り直さず、上の不一致として扱います。

flag の違う map だけでなくすべてを作り直すのは、`graceful_restart` での upgrade のためです。前回の program は持っている map で転送を続け、起動の最後に自分の program に差し替えた時点から新しい map を使います ([XDP program の attach](#xdp-program-の-attach))。前回の program は peer と owner (`bd_peer_map` と `bd_peer_owner_map`)、学習した FDB entry とそれが指す peer のように、いくつかの map を組で読みます。一部の map だけを作り直すと、この起動が書き換える map と前回のままの map が組になり、前回の program が食い違った状態で転送します。すべてを作り直せば、前回の program は前回の一揃いを、この起動は新しい一揃いを使います。前回の map を書くのは前回の program の FDB の学習だけで、差し替えまでに学習した MAC は差し替えた後にもう一度学習します (それまでは unknown unicast として flood します)。この起動で差し替えまでに書いた変更は、差し替えた時点で転送に効きます。

downgrade で flag の無い build に戻すと、古い build はこの flag 付きの pin を不一致として拒否します。[pin した map の作り直し](#pin-した-map-の作り直し) の手順に従い、最後の起動で古い build を使ってください。新しい build が pin を作り直したあと、最初の起動が verifier などで失敗した場合も同じです。

## graceful restart

`settings.graceful_restart.enabled` (`pin_maps` が必要) を有効にすると、BGP で学んだ経路の転送を再起動の間も続けます。考え方は BGP Graceful Restart (RFC 4724) の restarting speaker と同じです。BGP 側の動きは [srv6_bgp.md](srv6_bgp.md#graceful-restart) にあります。

- **data plane**: XDP / TC の link を pin するので、停止 (crash を含む) の後も program は attach したまま、前回の map で転送を続けます。次の daemon が link を引き継ぎ、起動を終えてから自分の program に差し替えます ([XDP program の attach](#xdp-program-の-attach))
- **停止**: auto-advertise の経路を withdraw せず、End.DT4 / DT6 の SID も消しません。EVPN auto-advertise も同じで、RT2 / RT3 と Ethernet Segment の経路を withdraw せず、End.DT2 / DT2M の SID も消しません。BGP の kernel の経路 (`ipv6_unicast`) も消しません。session は NOTIFICATION を送らずに閉じるので、相手は経路を stale として保ちます。crash (SIGKILL) でも TCP が閉じるだけなので、相手は同じように保ちます
- **起動**: `--bgp-enabled` の起動では、前回の BGP applier が書いた VPN の trigger と ECMP group、BGP の kernel の経路を消さずに残し、「前回の状態」として覚えます。前回の applier が書いた EVPN の FDB entry、bridge domain の peer、segment の ECMP group も同じように残します。`bgp.global.local_asn` を前回から変えた起動では、前回の ASN の entry は残さずに消します ([vrf.md](vrf.md#起動時の-bgp-の-entry-の削除))。auto-advertise は、前回の End.DT4 / DT6 の SID のうち、記録の VRF の名前、device、behavior が同じものを引き継ぎます。EVPN auto-advertise は、前回の End.DT2 / DT2M の SID のうち、bridge domain と bridge の device が同じものを引き継ぎます ([auto-advertise の service SID](#auto-advertise-の-service-sid))。新しく割り当てると、相手の stale の経路が指す SID が別の VRF に decap されうるためです。前回の SID の function は、locator の登録の直後に予約するので、plugin などに割り当てられることはありません。locator が無くなった SID は予約できず、引き継ぎもしませんが、掃除で消します。起動が途中で失敗したときは、withdraw も SID の削除もしません
- **前回の状態の掃除**: config の全 neighbor (`admin_down: true` のものを除く) から、graceful restart の family のうちその neighbor に設定したものの End-of-RIB が届くか、起動が終わってから `restart_time_sec` が過ぎると、前回の状態のうち、この起動で経路を受け直さなかったものを消します。trigger を先に、ECMP group を後に消し、どの VRF も引き継がなかった SID も消します (`auto_advertise` を無効にして再起動した場合も同じです)。受け直したのに kernel に書き込めなかった IPv6 unicast の経路は、前回の経路を消さずに残します。起動時の kernel の経路の読み込みは、ほかのプログラムが table を変えている間だと経路を取りこぼすことがあるため、掃除では main table の経路の一覧を取り直し、前回の BGP の経路を探します。この実行で受け直した経路や書き込んだ経路、書き直し待ちや撤去待ちの経路、今回の掃除ですでに削除を試みた prefix は飛ばし、残りの経路を消して、消す経路が見つからなくなるまで一覧を取り直します (最大 5 回、kernel が中断の印を付けた dump はやり直すので合計で最大 25 回)。受け直した経路の書き込みと、掃除で消せなかった BGP の kernel の経路、VPN の trigger、ECMP group の撤去は、[書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行) でやり直します。trigger を消せないうちは、その trigger がどの group を指すか分からないので、前回の group をすべて残し、trigger を消せた後で消します。その間に別の owner のものになった entry には触れず、消し直す対象から外します。log に `graceful restart: removed the forwarding state of the earlier run` を 1 行出し、`after` が起動 (BGP の起動) からの時間です。掃除のうち EVPN の部分は [graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry) に書きます
- **消せなかった SID**: 掃除で消せなかった前回の SID は、消せるまで残り、前回の device に decap し続けます。その device がもう別の VRF のものでも同じです。掃除の log の `service_sids_pending` がその数です。消し直すたびに `earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying` の warning を出し、`pending` に残りの数、`retry_in` に次に消し直すまでの時間を載せます。消し直しは 1 秒後から間隔を倍にし、1 分ごとまで延ばして続けます。すべて消せると `removed the earlier-run SIDs left by the sweep` を出して終わります。entry が前回のものから替わった SID は、その entry に触れずに消し直しの対象から外します。daemon を止めると消し直しも止まり、残った SID は pin した map に残るので、次の起動が扱います
- **前回の状態があったか**: pin dir に前回の map が残っていたときだけ、相手に「転送の状態を保った」と伝えます (Capability の Restart State bit と Forwarding State bit)。host の再起動の後など、pin dir が空のときは伝えません

作り手ごとに、`graceful_restart` で再起動を越えて残るものは次のとおりです。

| 作り手 | 残るもの | 再起動の後 |
|---|---|---|
| data plane の program (XDP / TC) | pin した link。前回の program が前回の map で転送を続ける | 引き継いで、起動の最後に自分の program に差し替える |
| BGP で受けた経路 (VPNv4 / VPNv6 / IPv6 unicast) | headend の trigger と ECMP group、kernel の経路 | 受け直したものは書き直し、受け直さなかったものは掃除で消す |
| BGP で受けた経路 (EVPN) | FDB entry、bridge domain の peer、segment の ECMP group | 受け直したものは同じ場所に書き直し、peer の index も変えない。受け直さなかったものは掃除で消す ([graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry)) |
| BGP で受けた経路 (MUP / SR Policy) | MUP の downlink と uplink、SR Policy の entry | 掃除まで残し、受け直さなかったものを掃除で消す。同じキーと owner のセッションを受け直し、その経路が同じ VRF を指して SID を解決できる場合、掃除では MUP の entry を残す。applier は引継ぎを再試行し、セッションが gate の参照を取得するまで uplink の gate も残す |
| auto-advertise | 相手の経路 (stale)、End.DT4 / DT6 の SID | 同じ SID で、VRF table にある prefix を広告し直す。neighbor を足す前に広告し終えるのを待つので、この node の End-of-RIB より先に届く (待つのは最大 5 秒)。table から消えた prefix は、この node の End-of-RIB で相手が消す |
| EVPN auto-advertise | 相手の経路 (stale)、End.DT2 / DT2M の SID | 起動時に有効にする bridge domain は SID を引き継ぎ、RT3 と、bridge の FDB にある MAC の RT2 を広告し直す。`state.json` から戻した Ethernet Segment も経路を広告し直す。neighbor を足す前に済ませるので、この node の End-of-RIB より先に届く |
| operator の RPC の entry (`sid`、`hv4` / `hv6`、`peer`、`fdb` など) | pin した map の entry (`pin_maps` で残り、`graceful_restart` には関係しない) | そのまま |
| operator の BGP 広告 (`bgp advertise-*`)・MUP (`mup create`)・local SR Policy (`sr-policy`) | `state.json`、および graceful restart の family では相手の経路 (stale) | neighbor を足す前に `state.json` から再登録・再広告する |
| cplane plugin | 登録 (cplane store)、pin した map の entry | neighbor を足す前に restore し、最初の宣言を最大 5 秒待つ。local SID は、宣言が pin した entry と同じなら entry を残し、locator、argument の長さ、decap VRF を変える宣言は古い SID を drain させながら新しい address へ移し、それ以外の違いなら作り直す。宣言しなかった local SID は消す ([daemon の再起動と復元した group](cplane-plugin.md#daemon-の再起動と復元した-group)) |
| XDP plugin | 登録の記録 | 起動の初めに、記録した ELF を同じ slot に load し直す。controller に割り当てて pin した map は引き継ぎ、割り当てていない map は空から始まる |

BGP の neighbor を足す前に宣言を待つ時間と、同期が決まった後に headend を残す時間は別です。停止中に経路が消えていても、同期が決まってから最大 5 秒は以前の宛先へ転送し続けることがあります。graceful restart が無効なら、input policy を持たない plugin の最初の宣言で、pin した headend がすぐに消えることがあります。

対象外のもの:

- MUP の uplink は、復元した plugin が経路を受け取る前に宣言し直すと消えることがあります
- 停止中に binding を変えた場合、前回の entry は掃除まで前の binding のまま転送します (最大 `restart_time_sec`)
- 掃除までは、前回と今回の ECMP group が `ecmp_group_map` に同時に載ります。`settings.entries.ecmp_group.capacity` に両方の余裕が要ります。余裕が無いと、新しい group を書き込めなかった prefix は、掃除まで前回の trigger と group で転送します
- 掃除では、受け直した policy が引き継がなかった前回の `sr_policy_map` の entry を消します。掃除の後も前回の VPN の trigger や ECMP group が残っているときは、headend の entry か ECMP の path がまだ指している entry を、指すものがなくなったと確認できるまで残し、その policy_id をほかの policy に渡しません

### graceful restart での EVPN の entry

data plane は、remote の MAC 宛ての frame を FDB entry (`fdb_map`) で引きます。FDB entry は bridge domain の peer (`bd_peer_map`) の index を持ち、peer が SID list を持ちます。BUM frame は、その bridge domain の flood 用の peer に送ります。`graceful_restart` を有効にして `--bgp-enabled` で起動すると、これらをすべて残します。vinberod が止まっている間も、経路を受け直している間も、remote の MAC 宛ての frame と BUM frame の転送が続きます。

BGP applier が書いた entry は、次のように扱います。

- applier の owner を持つ FDB entry、bridge domain の peer、segment の ECMP group は、起動時に消しません。前回の状態として覚えます。起動時に FDB entry か peer を読めなかったときは、3 つのどれも覚えず、error を log に出します
- 受け直した経路は、entry を同じ場所に書き直します。RT2 は前回の FDB entry に上書きします。peer は、End.DT2U の SID が同じ前回の peer を、同じ index のまま書き直します。RT3 は、End.DT2M の SID が同じ前回の flood 用の peer を引き継ぎます。member が複数ある segment は、同じ ESI の前回の peer を同じ index のまま引き継ぎ、新しい ECMP group を指すように書き直します
- daemon が止まっている間に別の PE へ移った MAC は、その RT2 が届いたときに、新しい PE の peer を指すように書き直します。それまでは前回の PE に転送します
- 掃除は、受け直さなかったものを FDB entry、bridge domain の peer、segment の ECMP group の順に消します。peer は、どの経路も引き継がなかったものを消します。消せなかった FDB entry が指している peer は残します。data plane が peer の背後で学習した MAC は、peer と一緒に消します。消すのは、その index を別の peer に渡す前です。この MAC を消せなかった間は、applier は空いている index に unicast 用の peer を書かず、再試行でまず MAC を消します。消した数は、掃除の log の `evpn_fdb`、`evpn_peers`、`evpn_groups` に出ます
- 掃除の前に、この起動の経路が引き継いだ peer は、その経路が withdraw されたり置き換わったりしても、まだ受け直していない前回の FDB entry が指している間は残します。前回の peer を引き継いだ segment が掃除の前に解消したときは、その peer を指す前回の FDB entry を、peer と一緒に消します
- IRB を設定した bridge domain では、MAC と IP address を持つ RT2 から vinberod が bridge device に書いた permanent の neighbour entry も、再起動をまたいで残ります。掃除は、経路を受け直さなかったものを FDB entry より先に消します (`svi_neighbors`)。`graceful_restart` を無効にした起動と BGP を無効にした起動では、すべての VRF の bridge で前回の entry を起動時に消します。消すのは、vinberod が書く `permanent` で `extern_learn` の entry だけです。operator が `extern_learn` を付けずに書いた permanent の entry や、FRR などの EVPN の daemon が remote の host に書く noarp の entry は残します
- local attach の Ethernet Segment の DF と member は、peer から EVPN の End-of-RIB が最初に届くまで (届かないときは掃除まで)、前回の run が `esi_map` と `esi_peer_map` に残したままにし、そのあと受信した RT4 から選び直して書きます ([Ethernet Segment](#ethernet-segment))
- 前回の FDB entry を消した後は、EVPN auto-advertise を有効にした bridge の FDB を読み直します。daemon が止まっている間に local の port へ移り、前回の PE が RT2 を送らなくなった MAC は、このとき local の entry として書き、広告します。bridge の FDB を読めなかったときは、1、2、4、8、16 秒後に読み直します
- 掃除が bridge domain の peer を消した後は、EVPN の経路を replay します。peer の index に空きが無くて書けなかった経路や segment を、このとき書きます
- RT2 を受け直したのにまだ書き込めていない FDB entry は、書き込めるまで peer とともに残します ([書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行))
- 以前の版が 8〜31 に書いた Ethernet Segment の peer は、そこを指す FDB entry とともに起動時に消します ([BD peer の index](#bd-peer-の-index))。log に `removed earlier-layout Ethernet Segment peers in the flood range before graceful restart` を出します

cplane plugin が書いた entry (`PluginEvpnForward`) は、次のように扱います。

- plugin の restore では、input policy がその plugin に委譲している bridge domain の FDB entry と peer を残します。ほかの bridge domain のものは消し、MUP の uplink も消します
- 宣言は、宣言にある MAC を同じ場所に書き直します。宣言した peer は、内容が同じ前回の peer の index に書くので、そこを指す前回の FDB entry はそのまま転送を続けます。SID list を変えた peer は、元の peer を指す前回の FDB entry のうち、どの宣言にも無いものがある間は、別の index に書きます
- 掃除の後、plugin に入力を replay します。その replay の最初の完全な宣言で、どの宣言も引き取らなかった前回の entry を消します。replay がどうなっても、掃除の後、5 秒か T_stale (plugin の `stale_seconds`) の長いほうがたてば消します ([復元した group](cplane-plugin.md#daemon-の再起動と復元した-group))

次の限界があります。

- plugin は、前回の entry が消えるまで、宣言した entry に加えて前回の entry も持ちます。その間は、plugin が持つ転送の entry の数が `quotas.max_headend_entries` を超える場合があります
- entry を残せるのは、それを書いた owner だけです。daemon が止まっている間に経路が applier から plugin へ、または逆へ移った MAC は、掃除が前回の entry を消した後で、新しい owner が書きます
- 受け直した経路が、書き込みの失敗以外の理由 (source locator が未登録など) で掃除の時点でも待っていると、前回の entry は掃除で消え、書き込めるようになったときに戻ります
- 掃除は、`bgp.dynamic_neighbors` で受け入れた neighbor を待ちません。その neighbor の経路が掃除より後に届くと、その経路から書いた前回の entry は掃除で消え、経路が届いたときに書き直されます
- daemon が止まっている間に local の port へ移った MAC は、前回の PE が RT2 を送り直している間は remote の entry のままです
- EVPN の End-of-RIB を送らない相手がいると、掃除は `restart_time_sec` まで待ちます

plugin の local SID と、それを使う VRF の経路には、次の限界があります。

- 再起動の後の最初の宣言で aux か slot を変えた SID は、entry を消してから作り直すことがあり、その間その SID は止まります。locator、argument の長さ、decap VRF を変える宣言は、名前を新しい address へ移します。古い SID は、その entry が記録どおりに pin されていれば (`pin_maps`) drain する間転送を続け、そうでなければすぐに消えます ([cplane-plugin.md](cplane-plugin.md#data-plane-境界と-aux))
- input policy を持つ plugin は、key を持つ group を宣言したかどうかによらず、scope に入る local SID を残し、宣言し直したときに引き継ぎます ([cplane-plugin.md](cplane-plugin.md#local-sid-と-daemon-再起動))
- plugin の最初の宣言が 5 秒の待ちに間に合わないと、その SID を使う VRF の経路は、この node の End-of-RIB の後に BGP に入ります。相手はその間、その経路を消します
- 記録した XDP plugin を load し直せなかった slot は空のままです。登録し直すまで、その slot に dispatch する SID と headend entry の packet は、kernel が転送するものなら落として `SLOT_EMPTY_DROP` に数え、転送しないものは先へ進めます。tenant の VRF の headend entry のパケットは kernel へ渡し、kernel がその VRF で経路を引きます。その SID を使う VRF の経路も広報しません
- XDP plugin が持つ map のうち controller に割り当てていないもの (counter など) は、再起動で空から始まります

完全に止めたいとき (相手にも経路を消させたいとき) は、`graceful_restart.enabled` と `graceful_restart.long_lived.enabled` を両方とも false にして再起動してから止めます。

## upgrade と downgrade

### upgrade の手順

`state.json`、cplane store、XDP plugin の記録は disk にあるので、daemon を入れ替えてもそのまま使えます。

1. release notes で、pin した map の layout の変更 (map の key か value の size、`settings.entries.*.capacity`、`VINBERO_SDK_VERSION` の BREAKING な変更) を確かめます。変更があれば、新しい版は pin を引き継げません。[pin した map の作り直し](#pin-した-map-の作り直し) の手順で、転送を止める時間を確保してください
2. vinberod を止め、次の backup を取ります (既定の path。存在するものだけで十分です)。downgrade するときにも使います。

   ```bash
   cp -a /var/lib/vinbero/state.json /var/lib/vinbero/state.json.bak
   cp -a /var/lib/vinbero/cplane-plugins /var/lib/vinbero/cplane-plugins.bak
   cp -a /var/lib/vinbero/xdp-plugins /var/lib/vinbero/xdp-plugins.bak
   ```

3. 新しい binary で `vinberod -c vinbero.yml` を起動します。`graceful_restart` を有効にしていれば、停止の間も前回の program が前回の map で転送を続けるので、転送を止めずに新しい版へ入れ替えられます。新しい版は起動の最後に自分の program へ差し替えます。`BPF_F_RDONLY_PROG` だけが違う pin は、このときに作り直されます ([`BPF_F_RDONLY_PROG` への移行](#bpf_f_rdonly_prog-への移行))
4. XDP plugin は記録から load し直します。新しい版の検査 (SDK の BREAKING な変更を含みます) に反する ELF は load されず、slot が空のままになります。log の warning を確かめ、必要なら新しい header で作り直して `vinbero plugin register` で登録し直してください
5. `vinbero plugin cplane stats` で unrestored (復元されなかった) plugin が無いこと、`vinbero plugin aux list` で `reserved` の index が想定どおりであること、`vinbero stats show` でカウンタが増えていること (再起動で 0 から始まります) を確認します

`examples/graceful-restart` は、`GRST_UPGRADE_FROM` に古い `vinberod` を指定すると、この in-place upgrade を試します ([README](../../../examples/graceful-restart/README.ja.md))。

### 古い daemon が新しい store を読むとき

cplane store の manifest は version 2〜9 で、daemon は登録内容に必要な最も新しい version を書きます。version 2 が基本、3 が input policy、4 が native、5 が SR Policy、6 が probe の宛先、7 が host の観測と prefix の grant、8 が controller に割り当てる XDP の map、9 が `publish` と `plugin:` の観測です ([cplane store](cplane-plugin.md))。

古い daemon は、自分が書かない version の manifest を復元せず、登録を unrestored として残します (`vinbero plugin cplane stats` に出ます)。pin した state はそのまま残り、disk 上の grant もそのまま残るので、新しい版に戻せば登録し直せます。古い daemon で動かす plugin は、その daemon が読める version で登録し直してください。

local SID の inventory は version 1 と 2 があり、drain 中の SID があるか、2 世代目以降の address を持つ名前 (またはその世代の記録を消した名前) があるときは version 2 になります。version 1 しか読まない daemon は version 2 の inventory を拒否するので、downgrade の前に drain が終わるのを待つか、その SID を削除してください。

`state.json` は、この版が知らない field を持つ record があると起動を拒否します。その record 自体を知らない古い版は、それを読まずに起動し、次に `state.json` を書くときに消します。record は読むが field を知らない版は、その record で起動を拒否します。どちらの向きでも、入れ替えの前に `state.json` を控えてください。

### downgrade の前に

downgrade では、新しい版だけが知っている状態を先に片付けます。手順は次のとおりです。

1. 今の daemon が動いているうちに、downgrade 先で使えない登録を解除します。headend の `paths` を宣言する plugin があり、pin した map を使い続ける場合は、plugin ごとに `vinbero plugin cplane unregister --name <name>` を実行して成功を確認します。古い data plane は予備の path を通常の path として扱い、主経路が正常でも予備経路にトラフィックを送ることがあります
2. controller に XDP の map を割り当てた登録 (manifest version 8 以上) も、今の daemon が entry と pin を消せるうちに同じコマンドで解除します。古い版は権限を復元できず、別の map で program を load します。pin が残っていると、再び新しい版にしたときに古い値を読み込むおそれがあります
3. drain 中の local SID があれば、終わるのを待つか、その SID を削除します。`local-sids/state.json` の `version` が 2 なら、drain 中の SID か、2 世代目以降の address を持つ名前があります。restore されなかった plugin の drain は `vinbero plugin cplane stats` に出ます。version 1 しか読まない daemon は version 2 の inventory を拒否します
4. vinberod を止めます。`state.json` と cplane store を控えていないときは、ここで控えます
5. `service_sids` の EVPN の記録 (`bd_id` 付き) と、`runtime_bgp_peers` の `passive_set` / `ebgp_multihop_set` / `add_paths_receive_set` は、それを知らない版で起動できません。upgrade の前に控えた `state.json` を戻すか、記録から取り除きます。控えた `state.json` を戻すときは、止めたまま次を実行します (既定の path)。

   ```bash
   cp -a /var/lib/vinbero/state.json.bak /var/lib/vinbero/state.json
   ```

6. downgrade 先の build が `BPF_F_RDONLY_PROG` 付きの pin を拒否する場合は、その build で [pin した map の作り直し](#pin-した-map-の作り直し) を行います。この手順の最後の起動が、downgrade 後の最初の起動になります。拒否しない場合は、downgrade 先の build を配置し、`vinberod -c vinbero.yml` で起動します
7. `vinbero plugin cplane stats` で unrestored の plugin が無いこと、`vinbero stats show` でカウンタが増えていることを確認します。古い daemon で plugin を動かすときは、その daemon が読める manifest version で `vinbero plugin cplane register` で登録し直します ([cplane-plugin.md](cplane-plugin.md#保存した登録が今の検査を通らないとき))

そのほかの record も、知らない field を持つと起動を拒否するか、古い版が次の保存で消します。各 record の規則はその節にあります。`state.json` を控えておけば、戻したときに元の記録を使えます。

## 再起動のチェックリスト

schema が変わって pin に互換性がない場合は、[pin した map の作り直し](#pin-した-map-の作り直し) の手順に従ってください。通常の再起動は次の手順で行います。

1. **上流ルーティングで draining** (可能なら)。SID を減らす / BGP で切り離すなど
2. `vinberod` 停止
3. (必要なら) `ip link set dev <iface> xdp off` を実行。`graceful_restart` では実行しません (残した link を次の daemon が引き継ぎます)
4. `vinberod -c vinbero.yml` 再起動 → Ethernet Segment と L2 headend の回線の復元、Bridge / VRF の reconcile、vrf_id と実行時 AC と ingress policy の復元、XDP attach (`graceful_restart` では引き継ぎ)、API で作った binding と locator の復元が自動で走ります
5. SID / Headend を再投入します
   - `pin_maps.enabled: false`: **SID / headend など、map に直接入れた entry を外部コントローラから全部再投入**します
   - `pin_maps.enabled: true`: RPC で入れたエントリは bpffs から復元されるので再投入は不要です。BGP の applier が書いたエントリは起動時に消え (BGP を無効にした起動でも消えます)、経路を受信し直すと戻ります。`graceful_restart` を有効にして BGP を有効にした起動では、前回と同じ ASN の、graceful restart の family のエントリは消えず、受け直すまでそのまま転送します ([graceful restart](#graceful-restart))
   - L2 headend の回線、locator、Ethernet Segment、auto-advertise の service SID、および `--bgp-enabled` 時の local SR Policy・local MUP 経路・operator の BGP 広告は、どちらの場合も `state.json` から戻るので再投入は不要です
6. XDP plugin は登録の記録から load し直すので、登録し直す必要はありません。ELF を変えるときだけ `vinbero plugin register` で登録し直します。control-plane plugin も store から restore しますが、native のものは、新しい daemon の native の identity が同じ間だけです。Go の version、`go.mod`、`go.sum`、control-plane SDK か native adapter の Go の source を変える build は identity を変えます (`identity.go` がそれを挙げます)。そのときは unrestored のまま残ります (log と `vinbero plugin cplane stats` に `native implementation identity changed` と出ます)。転送の状態は pin されたまま残り、委譲していた経路も built-in の applier に渡りませんが、登録したときと同じ flag で同じ名前で登録し直す (`vinbero plugin cplane register --name <plugin> ...`、[cplane-plugin.md](cplane-plugin.md#保存した登録が今の検査を通らないとき)) までは何も更新されません
7. トラフィック監視 (`vinbero stats show`, `stats slot show`) で、カウンタが増えていることを確認します

## 将来拡張候補

- cplane plugin が書く MUP の uplink の graceful restart
- schema migration ツール (`vinbero admin pin-migrate` 等で capacity 変更を無停止適用)

これらは未実装です。現状は `pin_maps.enabled: true` でデータは残せますが、capacity / schema 変更時のリロードが要ります。XDP の attach は、`graceful_restart` が無効なら起動ごとに attach し直します。
