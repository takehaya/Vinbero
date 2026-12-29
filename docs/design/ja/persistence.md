# Persistence (永続化) と再起動時の挙動

「daemon (`vinberod`) を落とした / 再起動した後、何が残り、何が消え、何が自動で戻るか」をまとめたドキュメントです。運用スクリプトや構成管理 (Ansible / etc.) で **どのリソースを何度も投入し直す必要があるか** を判断する基準になります。

## 再起動の後に残るもの

起動のたびに `internal.devices` を含む設定ファイル `vinbero.yml` を読み直します。vinberod がディスクに状態を保存する場所は、[状態ファイル](#永続化層-statejson) (`state.json`)、cplane store、[XDP plugin の登録先](#plugin-登録) (`xdp-plugins/`) の 3 つです。表ではホストを再起動してもこれらのファイルは残るとします。bpffs の pin はホストの再起動で消えます。

中央の 2 列は daemon だけを再起動した場合です。GR は `pin_maps` を有効にした [graceful restart](#graceful-restart) を指します。BGP と control-plane plugin を使うときは `--bgp-enabled` を付けます。control-plane plugin の復元には、有効な store を読み取れることが必要です。復元できなかった記録がないかログを確認してください。

| 作成したもの | pin ありで再起動 | pin なしで再起動 | ホストを再起動 |
|---|---|---|---|
| [bridge、member、VRF device (`vrf bridge-attach`、`vrf bridge-member-add`、`vrf create`)](#永続化層-statejson) | kernel に残る device を `state.json` に合わせる | 同左 | `state.json` から再作成 |
| [vrf_id、実行時 AC、ingress policy (`vrf ac-add`、`vrf policy`)](#vrf-の-ingress-policy) | XDP attach 前に `state.json` から復元。policy は設定を優先 | 同左 | 同左 |
| [実行時の device (`device attach`)](#xdp-program-の-attach) | 存在すれば `state.json` に従い再び attach | 同左 | 同左 |
| [L2 回線と ESI (`hl2 create`)](#l2-headend-の回線) | ifindex、名前、MAC が一致すれば記録から書き直す | 同左 | 同左 |
| [locator (`locator create`)](#locator) | `state.json` から復元。同名か同一 prefix なら設定を優先 | 同左 | 同左 |
| [Ethernet Segment (`es create`、`es df-set` / `df-clear`)](#ethernet-segment) | `state.json` から復元。GR では DF 候補も残る場合あり | `state.json` から復元 | 同左 |
| [VRF の BGP binding (`vrf-bgp bind`)](#vrf-の-bgp-binding) | `state.json` から復元。同じ VRF では設定を優先 | 同左 | 同左 |
| [自動広告する service SID (End.DT4 / DT6 / DT2U / DT2M)](#auto-advertise-の-service-sid) | 一致する SID を再利用するか `service_sids` から復元 | `service_sids` から復元 | 同左 |
| [運用者の広告、MUP、local SR Policy (`bgp advertise-*`、`mup create`、`sr-policy`)](#operator-の-bgp-広告muplocal-sr-policy) | peer 接続前に `state.json` から復元できた分を再登録 | 同左 | 同左 |
| [実行時の BGP peer、policy、IRB](#runtime-の-bgp-peerpolicyirb) | `state.json` から復元。一部は pending のまま残ることもある | 同左 | 同左 |
| [運用者の SID function、aux、owner、headend、peer、VLAN table、静的 FDB (`sid`、`hv4`、`hv6`、`peer`、`vt`、`fdb`)](#bpf-map-in-memory-vs-pinned) | pin した map に残る | 消失。API で再登録 | 同左 |
| [SID の保留](#locator) | 対象の保留は全期間を取り直す | 消失 | 消失 |
| [BGP の受信経路 (VPN、EVPN、MUP、SR Policy)](#graceful-restart) | 再受信で復元。GR では掃除まで転送を継続できる | 再受信で復元 | 同左 |
| [XDP program (`plugin register`)](#plugin-登録) | 記録した ELF を同じ slot に再ロード | 同左 | 同左 |
| [control-plane plugin の登録](#永続化層-statejson) | module と登録内容を cplane store から復元 | 同左 | 同左 |
| [plugin の local SID](#永続化層-statejson) | 再宣言と一致する entry を引き継ぐ | 再宣言が記録と一致すれば予約した SID を再作成 | 同左 |
| [plugin の headend と EVPN 経路](#graceful-restart) | replay と再宣言。GR で EVPN を引き継ぐのは委譲された範囲だけ | replay と再宣言 | 同左 |
| [plugin の SR Policy candidate](#plugin-の-sr-policy-candidate) | GR では有効な `<name>.srpolicy`、それ以外は再宣言 | 再宣言 | GR では有効なファイル、それ以外は再宣言 |
| [controller の map の entry (`MAP`)](#controller-に割り当てた-xdp-program-の-map) | ロード前に `plugin_maps/` を開き、宣言に合わせる | controller が入力から再作成 | 同左 |
| [公開した値 (`publish`)](#永続化層-statejson) | 消失。再宣言まで読み手には `pending` | 同左 | 同左 |
| [観測値 (`observe`)](#永続化層-statejson) | 現在の値を読み直す | 同左 | 同左 |
| [学習した MAC](#graceful-restart-での-evpn-の-entry) | TC は bridge の FDB、XDP は `fdb_map` を再読込 | TC は bridge の FDB を再読込、XDP は再学習 | 通信から再学習 |
| [全体と slot ごとの統計](#stats-値) | リセットし、通信から集計し直す | 同左 | 同左 |
| [XDP / TC の attach](#xdp-program-の-attach) | 再び attach。GR では pin した link を引き継ぐ | 再び attach | 同左 |

API だけで組んだ L3 tenant (VRF device、AC、device attach、binding、locator、auto-advertise) と、EVPN auto-advertise で組んだ L2 segment (bridge facet、member、AC、回線、binding、locator) は、`pin_maps.enabled: false` でも再起動の後に何も入れ直さずに戻ります。`bgp advertise-*`、`mup create`、`sr-policy create` で登録した経路やポリシーも `state.json` に保存され、`--bgp-enabled` の再起動で自動復旧します (`sid create`、`hv4`/`hv6 create`、`peer`、`vt`、`fdb create` など data plane map に直接登録する entry は `pin_maps.enabled: true` が必要)。

デフォルトは **外部コントローラが source of truth** として振る舞う設計 (`pin_maps.enabled: false`)。SRv6 制御状態は API クライアント側で保持します。`pin_maps.enabled: true` に切り替えれば kernel 側に BPF map を残せるので、daemon 単体でステートフル運用できます。

## 永続化層: `state.json`

`state.json` に永続化するのは **Network Resource (Bridge / VRF)、実行時に attach した device、VRF オブジェクトの vrf_id と実行時に足した AC、API で作った VRF の BGP binding、L2 headend の回線、locator、Ethernet Segment、VRF の ingress policy、auto-advertise の service SID (L3 VRF と EVPN bridge domain)、および operator の local SR Policy / MUP route / BGP 広告** です。保存先は `settings.state_path` (デフォルト `/var/lib/vinbero/state.json`)。

control-plane plugin の module と登録内容は別の [cplane store](cplane-plugin.md)
に保存されます。store 有効時は `local-sids/state.json` に local SID の名前と address、
locator 定義、dispatch 宣言も保存し、`local-sids.version` で導入済みを記録します。
`pin_maps` の有無にかかわらず、起動時に割り当てを予約します。plugin が同じ SID を
宣言し直したとき、pin した entry が宣言どおりなら entry を消さずに残し、decap の grant
だけを書きます (grant の map は pin しないためです)。
aux index は pin した entry から読み、VRF ifindex はその時点で求め直します。inventory が
欠落・破損している場合は起動を拒否します。store 無効時の SID 名は memory のみです。
詳細は [local SID と daemon 再起動](cplane-plugin.md#local-sid-と-daemon-再起動) を参照してください。

転送中の SID は、locator、引数長、`csid_flavor`、decap VRF のいずれかが変わると新しいアドレスに移ります。古い SID は drain 中も転送を続けます。転送中の entry がなければ、引数長か flavor だけの変更では予約したアドレスを再利用できることがあります。pin に残った entry か保留の記録から、同名の decap VRF が作り直されたと分かる場合は、SID の名前に新しいアドレスを予約し、古い entry は drain せずに削除します。その他の不一致では entry を作り直します。

`srpce` の登録内容、input policy、起点、設定した intent は store に残ります。GR でも BGP-LS の replay とその後の更新から最短経路を求め直します。plugin は観測値を改めて受け取ります。[公開した値](cplane-plugin.md) は再宣言が必要です。

store の directory がなく、作ることもできないとき (read-only の file system、volume なしで起動した container)、
vinberod は warning を出して store なしで動きます。何も復元せず、control-plane plugin の RPC は path を示す
error で `failed_precondition` を返すので、再起動で失われる plugin は登録されません。
directory があって開けないとき (読めない、または初めて使うときに書けない) は起動を止めます。そこにある plugin が
失われるためです。参照先のない symbolic link を通る path (そこに mount されていない volume) でも起動を止めます。

`pkg/netresource/manager.go` の ResourceManager が:
1. 起動時に `state.json` を読み込み、記録されていた Bridge / VRF デバイスを netlink で確認
   - table が 253〜255 の VRF の記録があれば、最初に起動を止めます ([vrf.md](vrf.md#kernel-device-facet))。そのときは次の項目の決定もせず、記録の member は変えません
   - 2 つの device の記録が同じ port を持つ場合 (port の移動で元の記録を直さなかった版が書いた state) は、先に 1 つに決めて warning を出します。今その port を持つ device に残し、ほかの記録から外します。host の再起動の後のように、どの device も持っていなければ、新しい記録を見分ける手掛かりが無いので、port を member として宣言する最後の記録 (bridge、VRF の順に数えます) に残します。宣言した記録が無く `runtime_members` だけなら、最初の記録に残します。warning には残した device と外した device が出るので、逆であれば正しい device に port を指定して作成か attach をやり直します
2. 欠けていれば再作成 (`ip link add` 相当)
3. 存在するものは Create と同じ検証と収束で adopt する (link 種別の確認、up、不足 member の enslave、VRF table の unreachable default、ifindex の更新)
   - 起動時は、記録が宣言する member を別の master からも戻し、host に無ければ起動を拒否します。動作中の Create は、要求に無い member を別の master から取らず、host に無くても失敗しません ([vrf.md](vrf.md#kernel-device-facet))
   - VRF の record は unreachable default の設定 (`no_unreachable_default`) と、Vinbero が自分で足した経路の family (`unreachable_default_added`) を持ちます。設定の無い古い record は未決定として扱い、起動時に config の値 (宣言が無ければ既定) で決めて書き戻します
   - 作成、adopt、起動時の reconcile は、unreachable default を足す前に、table にまだその経路が無ければ、保留として保存します (`unreachable_default_pending`: VRF の名前、table、family)。起動は、全 VRF の保留を経路を足す前に 1 回で保存します。VRF の record を保存する前に vinberod が終われば、次の起動で保留の family をその table の VRF の record に渡します。作成が record を保存しなかったときは、その名前の VRF device が table にある間は、その port の lookup が経路で止まるので、保留のまま残します (table を使う、opt-out していない別の追跡中の VRF があれば、その VRF が引き取ります)。後でその VRF を作成すると自分のものとして引き取り、device が無くなった後の最初の起動が、VRF の削除と同じ規則で経路を外します。失敗した作成が外せなかった経路も、同じように保留に残します ([vrf.md](vrf.md#kernel-device-facet))。途中で失敗した起動は、止まる前にこれらの経路の所有だけを保存します。足した経路と外した経路、VRF ごとの `no_unreachable_default`、保留です。ほかの内容 (member、runtime member、2 つの記録にあった port を残した側、ifindex) は起動が読んだときのまま残し、次の起動が決め直します
4. 稼働中に `vinbero vrf create` や `vinbero vrf bridge-attach` で変更があれば都度 disk に flush (VRF device も bridge も VrfService 経由で、vrf_id を持つ一級 VRF object の facet として管理される。bridge の state record は owning VRF 名も持つ)

これにより、`sudo reboot` した後でも `vinbero vrf show` の BRIDGE / BD_ID 列に以前と同じ Bridge が見えます (daemon が自動で restore する)。

堅牢性は次の 4 点で担保します。

- 書き込みは atomic です。同一ディレクトリの temp file に書いて fsync してから rename し、directory も fsync するので、書き込み途中の crash や ENOSPC でも直前の state.json が無傷で残ります。
- 同時に来た変更は、まとめて 1 回の書き込みで保存します (group commit)。書き込み中に来た変更は、次の 1 回の書き込みに相乗りします。書くのは常に state 全体なので、ある変更を含む書き込みは、それより前の変更をすべて含みます。RPC が成功を返すのは、その変更を含む書き込みが fsync を終えた後です。何も変えない RPC (同じ AC の足し直しなど) も、それまでの変更の書き込みが終わるまで待ちます。AC の追加と削除 (`VrfAcAdd` / `VrfAcRemove`) と device の attach と detach は、変更を済ませて VRF や device の lock を離してから書き込みを待つので、pod の作成と削除が続く間も、これらの RPC が 1 回ずつ fsync を待って並ぶことはありません。
- 保存の失敗は RPC エラーとして返ります。device、bridge、VRF の RPC は kernel device とメモリ上の記録を巻き戻さず、次に成功した保存が全量を書き直して収束します。VRF の BGP binding、L2 headend の回線、locator、Ethernet Segment、VRF の ingress policy の RPC は何も変えずに失敗します (後述)。
- boot の reconcile は fail-closed です。state の entry が実体化できない場合 (member NIC の消失、名前を別種の link に取られた等) は、entry 名と修復手順 (デバイスの復旧か entry の削除) を示すエラーで起動を拒否します。stale な ifindex のまま続行すると FDB watcher / EVPN / SID 参照ガードが誤った index で動くためです。parse できない state.json も同様に起動を拒否します (空 state で始めると管理下のデバイスを黙って放棄することになるため)。

VRF オブジェクトは `vrf_objects` に保存します。`next_vrf_id` は次に割り当てる id、`entries` は VRF 名ごとの `vrf_id` と `runtime_acs` です。`runtime_acs` の `remove_with_interface` は、interface が消えたら外す AC の印です ([vrf.md](vrf.md#ingress-facet))。kernel device を持たない VRF もここに入ります。`config` は、その VRF を起動時の読み込み (config file か、device / bridge の record) が作ったことを示します。API で作った VRF には付きません。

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

pin した map に state.json が記録していない vrf_id の状態が残っている場合 (state.json を失った、保存できなかった、などで)、起動時はその id より上から割り当て、その id の headend entry を消します。起動時の順序と、interface が消えた AC の扱いは [vrf.md](vrf.md#永続化と-boot) を参照してください。

`state.json` の最上位で既知の項目が重複すると、vinberod は読み込み時にその項目名を 1 回だけ警告に出し、Go の JSON decoder の規則に従います (配列は後の配列の長さに合わせて同じ位置の要素を更新し、`sr_policy_ids` では key ごとに最後の値を残します)。

state.json フォーマットは内部実装扱いで、手編集は非推奨です。`vinbero` CLI 経由で操作してください (例外は上記の修復手順と、bridge record の owning VRF 付け替え)。

### VRF の BGP binding

`vinbero vrf-bgp bind`、`vrf-bgp update`、`vrf-bgp rt add` / `rt remove`、`vrf-bgp family add` / `family remove` (CNI の ADD が作る binding を含む) で作った、または変えた binding は `runtime_vrf_bindings` に保存します。L3 (vpnv4 / vpnv6 / mup_ipv4 / mup_ipv6) と L2 (evpn) を区別せず、binding 全体を保存します。`vrf-bgp unbind` はここから消します。config の `bgp.vrf_bindings` は保存しません。

```json
"runtime_vrf_bindings": [
  {
    "vrf_name": "tenant-a",
    "rd": "65100:1",
    "import_rts": ["65000:100"],
    "export_rts": ["65000:100"],
    "families": {"vpnv4": {"route_targets": [{"rt": "65000:100", "direction": "both"}]}},
    "redistribute": ["static"],
    "default_locator": "LOC1"
  }
]
```

保存するのはメモリ上の binding そのものです。`families` の RT は登録した順で、方向は `import` / `export` / `both` のいずれかです。`import_rts` / `export_rts` は `families` から導かれる一覧ですが、順序も含めて同じに戻すために保存します。RT を持たない family も残します。起動時はこれを正規化し直さずに戻すので、`vinbero vrf-bgp list` の結果は再起動の前後で同じです。以前の版が RD や RT を点で区切った AS 番号などの別の書き方で保存していれば、戻すときに[10 進の形](srv6_bgp.md#rd-と-rt-の書き方)にそろえます。いまは受け付けない書き方の RT (`65000:01` など) は、保存したまま戻します。起動は止めませんが、どの経路にも一致しません。`max_prefixes`、`mup_gtp4_source_prefix`、`endpoint_behavior` も、設定していれば保存します。`endpoint_behavior` が 0 でも 0x8000 から 0xFFFE でもない記録は、ほかの壊れた記録と同じく起動を止めます。

起動時の扱いは次のとおりです。

- config が同じ VRF を `bgp.vrf_bindings` で bind していれば config を使い、保存した binding は捨てて state.json から消します。warning を 1 行出します。後で config からその binding を消しても、保存していた binding は戻りません
- config が bind している VRF に API で加えた変更 (bind し直し、RT や family の追加と削除、unbind) は、メモリと data plane には反映しますが保存しません。次の起動で config の binding に戻ります
- 復元は BGP の有無に関係なく行い、BGP session の起動、経路の受信、auto-advertise、plugin の復元より前に終えます。最初に受信した経路から、復元した binding で import 先を決めます
- binding が名前を挙げる VRF は、config が宣言しなくなっても、その vrf_id のまま残ります
- binding が `default_locator` に挙げる locator は、API で登録したものも binding の後、auto-advertise を始める前に戻るので ([locator](#locator))、保存した binding はそのまま auto-advertise を始めます
- この起動に無い family (`bgp.global.opaque_families` から消えた opaque family や、`has_rd` を外した opaque family) を挙げる binding は、その family ごと戻し、warning を 1 つ出します。その family は効かず、import の索引にも入りません。state.json に残り、`vinbero vrf-bgp list` は理由を添えて `pending` と示します。その family がある最初の起動から効きます。すべての family が pending なら、起動時の warning は binding ごとに 1 つです。その binding の service SID は予約も登録もせず、経路の redistribute も import もしません。RD の重複を調べるときはその binding も数えます。使える family を追加するか、次の起動で family が戻ると binding が有効になります。binding のほかの family はこれまでどおり効き、family の無い binding の意味も変わりません。`vrf-bgp family remove` で消せます。`vrf-bgp update` は binding の family を送り直すので、pending の family がある間は拒否されます。先にその family を消してください
- 保存した binding に以前の opaque family `ls` があると、`vinbero vrf-bgp list` は `ls` を `pending` と表示します。BGP-LS は VRF に bind できません。opaque family を引き続き使うには、まず別の名前で設定してください。次に binding から `ls` を削除し、新しい名前で family と route target を登録してください。
- `endpoint_behavior` に plugin の codepoint を持つ binding は、plugin が SID を宣言し直すまで経路を広報しません ([srv6_bgp.md](srv6_bgp.md#広報と取り消し))。plugin の復元は binding の復元より後で、BGP の neighbor を足す前です
- 保存した binding の auto-advertise を有効にできない場合 (挙げる locator が無い: config に負けて捨てた、locator を保存しない版の state.json から起動した、など) は、warning を出して起動を続けます。binding は残り、auto-advertise だけが止まります。locator を登録してから、同じ内容で `vinbero vrf-bgp bind` を実行すると広告を始めます。config の binding では、VPN の経路 (`redistribute`) の auto-advertise を有効にできなければ起動を止めます。EVPN auto-advertise は、どちらの binding でも warning を出して起動を続けます ([vrf.md](vrf.md))

binding の RPC は、state.json への書き込みが成功したときだけ成功を返します。書き込みに失敗した RPC は binding を変えません。メモリ、data plane、state.json は直前の状態のままで、エラーには state file を書けなかったことが出ます (`vrf-bgp bind` / `unbind` は VRF ごとの `errors`、それ以外は `internal`)。同じ RPC を繰り返せばやり直せます。bind では、state.json に書いてから経路の import と EVPN の広告に使い始めます。VPN の経路の auto-advertise は書く前に新しい binding で有効にし、書き込みに失敗すれば前の binding に戻します。unbind では、state.json から消してから外します。どちらも、失敗を返した変更が再起動で現れることはありません。書き込んだ後、RPC が結果を返す前に vinberod が止まった場合は、書いた内容で再起動します。失敗した bind が新しく作った VRF は、ほかに使うものが無ければ消します。例外として、state.json に書いた後で EVPN の SID を確保できず、state.json を元に戻す書き込みも失敗した場合は、file に新しい binding が残り、エラーにそのことが出ます。次に binding を変えて書き込みに成功したときに直ります。また、state.json の rename が済んだ後に directory の fsync だけが失敗した場合は、エラーを返しても file が新しい内容を持つことがあります。次に state.json を書いたときに、メモリの内容にそろいます。

- `runtime_vrf_bindings` が無い state.json は、保存した binding が無いものとして読みます
- この版が知らない field を binding の record に持つ state.json は、起動を拒否します。新しい版が書いた import の制限を黙って捨てると、別の tenant の経路を取り込むおそれがあるためです。field を消すか、書いた版で起動してください
- `runtime_vrf_bindings` を知らない版の vinberod は、この field を読まずに起動し、次に state.json を書くときに消します。その版に戻す前に state.json を控えておき、binding は config で宣言するか、起動後に bind し直してください
- 65535 を超える AS 番号を 10 進で読めない前の版の vinberod は、この版が保存した `70000:100` を `65535:100` として広報します。点で区切った `1.4464:100` で作った binding も、次の保存で 10 進に変わります。その版に戻すときは、控えておいた state.json を使うか、点で区切った形で bind し直してください

### L2 headend の回線

`vinbero hl2 create` (`HeadendL2Create`、CNI を含む) で作った回線は `runtime_l2_circuits` に保存します。`hl2 delete` と `hl2 flush`、interface の削除 (link watcher が回線ごと消します) はここからも消します。

`headend_l2_map`、`dx2v_map`、`esi_map` の各 entry は API で最後に書き込んだ人のもので、CNI が扱うのは自分で作った host veth の VLAN 0 の回線だけです。

```json
"runtime_l2_circuits": [
  {
    "interface": "vb1a2b3c",
    "ifindex": 12,
    "mac": "02:5e:10:00:00:01",
    "vlan": 0,
    "mode": "SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2",
    "src_addr": "fc00:1::1",
    "segments": ["fc00:3::3"],
    "bd_id": 100,
    "esi": "00:11:22:33:44:55:66:77:88:99"
  }
]
```

回線は `headend_l2_map` と同じく ifindex と VLAN で決まります。`interface` と `mac` は、作成した時点 (または daemon が見た rename の後) の interface の名前と hardware address です。起動時は、保存した ifindex の interface が今も同じ名前と hardware address を持つときだけ回線を戻します。推測では戻しません。

- interface が消えている、同じ名前の interface が別の ifindex で作り直されている、ifindex を別の interface が使っている (名前か hardware address が違う): 回線を戻さず、記録を消し、warning を出します。pin した map にその key の entry が残っていれば、それも消します。新しい interface が古い回線を引き継がないためです。回線が要るなら、その interface で作り直します
- 一致する: entry と ESI を書き直します。pin した map では entry が残り ESI (`headend_l2_ext_map`) は消えているので、ここで ESI が戻ります

稼働中の rename と hardware address の変更は、link watcher が記録に反映します。daemon が止まっている間の rename では回線は戻りません。

復元は state を読んだ直後、VRF table の reconcile と XDP attach より前に行います。table を閉じるかの判断は `headend_l2_map` を見るので、pin の有無にかかわらず保存した回線のある table は開けておきます ([vrf.md](vrf.md#encap-の外側の経路))。

RPC は、`headend_l2_map` と `state.json` の両方を書けたときだけ成功を返します。

- 作成: map に書いてから保存します。保存に失敗したら map を作成前の状態 (上書きした回線があればその回線) に戻し、エラーを返します
- 削除: 回線の記録に削除中の印 (`deleting`) を付けて保存し、map から消し、記録を消して保存します。最初の保存に失敗したら何も変えずにエラーを返します。map の削除か最後の保存に失敗したら、記録は削除中のままエラーを返します。同じ削除を繰り返すか次の起動で、削除が完了します。起動時は削除中の回線を戻さず、pin した map の entry を消します
- `hl2 flush`: 全回線に削除中の印を付けてから map を空にし、記録を消します。失敗時の扱いは削除と同じです
- interface の名前を解決できなくても、その名前と VLAN の記録が残り (link watcher が消す前など)、記録の ifindex が空いていれば削除は成功します。別の interface がその ifindex を使っている場合や、記録も entry もない場合は `not_found` です。

binding と同じく、state.json の rename が済んだ後に directory の fsync だけが失敗した場合は、エラーを返しても file が新しい内容を持つことがあります。次に state.json を書いたときに、メモリの内容にそろいます。

作成の map への書き込みと保存の間で daemon が強制終了すると、pin した map には記録の無い entry が残ります。RPC は成功を返していません。記録の無い entry (この field を知らない版が pin した map に残したもの) は取り込まず、そのまま残します。作り直すと記録されます。

- `runtime_l2_circuits` が無い state.json は、保存した回線が無いものとして読みます
- この版が知らない field を持つ記録、同じ ifindex と VLAN の記録が 2 つある state.json、mode や ESI を解釈できない記録は起動を拒否します
- この field を知らない版の vinberod は、field を読まずに起動し、次に state.json を書くときに消します。その版に戻す前に state.json を控えておき、回線は作り直してください

### locator

`vinbero locator create` (`LocatorCreate`) で登録した locator は `runtime_locators` に、登録した順で保存します。`locator delete` (`--force` を含む) はここから消します。config の `bgp.locators` は保存しません。

```json
"runtime_locators": [
  {
    "name": "LOC1",
    "prefix": "fd00:200::/48",
    "block_len": 32,
    "node_len": 16,
    "function_len": 16,
    "argument_len": 64,
    "behavior": "classic",
    "function_auto_start": 1,
    "function_auto_end": 65535
  }
]
```

`prefix` は host bit を落とした形、`behavior` は `classic` か `usid` です。

起動時の扱いは次のとおりです。

- 復元は BGP の有無に関係なく、登録した順に行います。cplane plugin の SID 予約の復元と config の locator の登録の後、BGP の applier、exporter、plugin、session、RPC server の前です。予約の後なので、plugin が持つ function は locator を戻した時点で使用中になります。保存済みの binding を復元した後、設定の binding の適用と広告より前なので、auto-advertise の SID、受信した経路の encap source (`bgp.global.source_locator`)、plugin の locator 参照は、最初から戻した locator を使います
- config が同じ名前の locator を `bgp.locators` で宣言している、または config の locator が同じ prefix を持つ場合は config を使い、保存した locator は捨てて state.json から消します。warning を 1 行出します。後で config から消しても、保存していた locator は戻りません
- IPv4-mapped (`::ffff:0:0/96` の中) の SID を作りうる locator は登録できません。以前の版が保存したものは、warning を 1 行出して捨て、state.json から消します。prefix が unspecified address と loopback address (`::/127`)、link-local address (`fe80::/10`)、multicast address (`ff00::/8`) のいずれかを含む locator は、起動時も API でも、warning を 1 行出して登録します。その SID の一部がそうした address になりうるためで、peer はそこへ経路を引かず、そうした SID を載せた VPN、MUP、EVPN の経路は拒否します
- config が宣言する名前の locator を API で作る (BGP を無効にして起動したときなど)、または消す変更は、メモリには反映しますが保存しません。名前は BGP の有無に関係なく config のものです
- 戻した locator からの割り当てのうち、binding の auto-advertise が作る End.DT4 / DT6 と EVPN の End.DT2U / DT2M は、`state.json` の `service_sids` に記録された前回の SID を優先して再利用します ([auto-advertise の service SID](#auto-advertise-の-service-sid))。新規の VRF や bridge domain に割り当てる前に既存分の function を予約するため、起動順や追加の VRF によって既存の SID 値がずれることはありません。`default_locator` が無く、SID を bridge domain の symmetric IRB だけが使う L3 VRF は、SID を切り出した locator が登録されている間はその locator を使い続け、そうでなければ記録された SID を持つ locator を使うので、それらの bridge domain のどれが先に有効になるかに左右されません。記録が無ければ、VRF 名の順で最初の bridge domain の `default_locator` を使います
- locator が function から作る address に entry、hold、予約のいずれかがあれば、別の割り当てには使えません。allocator は `sid_function_map` の key の index を参照します。SID の作成時、locator の追加後、再起動後で判定は同じです。同じ address に長さの違う prefix があれば、どの順に削除しても、最後の entry が消えるまで使用中です。plugin や exporter の掃除でも同じです。entry がなかった SID を削除しても、別の処理が書き込みに先立って取った予約は残ります。hold からの取り戻しには identity と範囲の検査が必要です
- 前回の auto-advertise や EVPN の exporter が作った SID で、この起動が引き継がなかったものは、`graceful_restart: true` では graceful restart の掃除で、`graceful_restart: false` では起動時に消します。daemon の停止中に locator を消したか、prefix や構成を変えたために、登録したどの locator の SID でもなくなったものも同じように消します (この SID は function を持ちません)。BGP を無効にした起動は config の locator を登録しないので、このような SID を消さずに残します。`graceful_restart: true` でも、End.DT2U / DT2M のうち、entry が指す bridge の device を bridge domain がもう持っていないものは起動時に消します ([auto-advertise の service SID](#auto-advertise-の-service-sid))。entry を消せなかった SID の function は使用中のまま残し、`graceful_restart: false` でも、[graceful restart の掃除](#graceful-restart) と同じように消せるまで消し直します (warning は `earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying`)
- locator の自動の割り当ては、空いている function を位置の順に、auto の範囲を一周ずつ回りながら渡します。function を解放しても位置は動きません。いまの一周の間に解放した function は、位置が `function_auto_end` を越えて先頭へ戻り、その function まで来るまで飛ばします。その locator で最後に解放した 4096 個に入る function は次の周からも飛ばすので、先頭へ戻る直前に解放した function を戻った直後に渡すことはありません。`function_auto_end` までに渡せる function がなくなったときは、位置をそこで先頭へ戻します。空いている function がすべて最後に解放した 4096 個に入るときは、自動の割り当ては失敗する代わりに、そのうち最も前に解放したものを渡します。function を明示した割り当ては、解放した function もすぐに取れます。位置も解放した function の記録も保存しないので、daemon の再起動の後は位置が範囲の先頭から始まり、再起動の前に解放した function も飛ばしません。再起動をまたいで残るのは、上で述べた、entry が残る SID の保護です
- 起動時と `locator create` 時には既存の canonical な SID の function を使用中に戻します。pin に残った有効な保留は [`sid_hold_time_sec`](configuration.md#settingssid_hold_time_sec) の全期間を取り直します。0 なら解除します。消えた保留は再登録できません。
- auto-advertise の SID を消せなかったときは、その function を解放せずに使用中のまま残します (EVPN の SID と同じです)
- 同じ prefix の action を変えても function は使用中のままです。入れ子の locator が同じ address を作れる場合、どれかを強制削除しても、残る locator からその address を割り当てることはできません

作成時は SID の一覧を確認し、locator の名前と prefix を予約してから `state.json` に保存します。保存中は manager の lock を放すので、別の locator からは割り当てができます。保存後に locator を公開し、source locator の登録に伴う経路の書き直しを始めます。削除時は使用中かどうかを確かめ、その locator からの割り当てを止めて保存します。一覧の読み取りや rename 前の書き込みに失敗した場合は変更を取り消します。rename 後に directory の同期だけが失敗した場合は、file とメモリの両方に変更を残します。crash 後の復元を保証できないため warning を出し、次の保存で書き直します。

- `runtime_locators` が無い state.json は、保存した locator が無いものとして読みます
- この版が知らない field を持つ記録、名前が空・prefix や behavior を解釈できない・bit 長が合わない記録、同じ名前か同じ prefix の記録が 2 つある state.json は起動を拒否します。cplane plugin の SID 予約と layout が合わない記録も起動を拒否します (API の作成なら拒否される値です)
- この field を知らない版の vinberod は、field を読まずに起動し、次に state.json を書くときに消します。その版に戻す前に state.json を控えておき、locator は config で宣言するか登録し直してください

### Ethernet Segment

`vinbero es create` (`EsCreate`) で作った Ethernet Segment は `runtime_ethernet_segments` に ESI の順で保存します。`es df-set` / `es df-clear` は記録の DF を書き換え、`es delete` はここから消します。

```json
"runtime_ethernet_segments": [
  {
    "esi": "01:00:00:00:00:00:00:00:01:00",
    "local_attached": true,
    "redundancy_mode": "ESI_REDUNDANCY_MODE_ALL_ACTIVE",
    "local_pe_src_addr": "fc00:1::1",
    "df_pe_src_addr": "fc00:2::2",
    "rd": "65000:1"
  }
]
```

`rfc7432` を選んだ segment では `df_election`、ID を指定した回線では `df_id` を state file に保存します。
旧版はこの 2 項目を読めません。
旧版に戻す前に方式を `legacy` に戻し、ID の指定を解除すると両方の項目が消えます。
自 PE が接続する `rfc7432` の segment があると、起動時にも BGP、EVPN auto-advertise、RD が必要です。
復元した回線の ID が不正なら、警告を出し、その BD では非 DF として扱います。
前回の entry を再利用できれば、最初の EVPN End-of-RIB、再起動時の掃除、運用者による差し替えのいずれかまで、前回の N と順位を保ちます。
その間に表示する origin は、再受信が済んだ分と自 PE のアドレスです。
再利用できないときは、RT4 の広報から 3 秒間は非 DF として扱います。

`legacy` では、`df_pe_src_addr` は operator が `es create` / `df-set` / `df-clear` で決めた DF です。BGP の DF 選出が書いた DF は記録しません。起動時には記録した DF を `esi_map` に書き、BGP の DF 選出がその segment について他の PE の RT4 を受けるまで、それが DF のままです。前回の run の DF を残す graceful restart (下の一覧の最後の項目) では、記録した DF が効くのは、保持が終わり、起動時に復元した segment を選んでから他の PE の RT4 を一度も受けていないときです (前回の run がその DF を効かせていた場合を除きます)。例外は EVPN auto-advertise が有効なときの `rd` を持つ segment で、ESI が下に述べる確認を通らない場合を除き、起動時に BGP の DF 選出が DF を決めます ([srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon))。`rd` は RT4 の auto-advertise に使う RD で、`esi_map` には無いのでここにだけ残ります。

Ethernet Segment は `pin_maps` の有無にかかわらず state.json から戻ります。`pin_maps` では `esi_map` と `esi_peer_map` も pin しますが、起動のたびに組み立て直す state として扱います (`pkg/bpf/bpf.go` の `pinnedRebuiltMaps`)。中身を残さない起動は load の前に 2 つの pin を消すので、どちらの map も空で始まり、前回の run が attach したまま残した program は自分の map をそのまま使い続けます。復元は `esi_map` を state.json から書き、state.json に無い entry を消します。`esi_peer_map` は BGP の applier が受信した RT4 から書きます。graceful restart は DF と member を残します (下の最後の項目)。

- 復元は state を読んだ直後、L2 headend の回線の復元の前に行います。VRF table の reconcile、EVPN の掃除、XDP attach、BGP より前です。ESI を持つ回線の最初のフレームから split horizon と DF の判定が効き、BGP の DF 選出は最初に受信した RT4 から local attach を見ます
- Ethernet Segment の記録は interface を持たないので、照合せずにそのまま戻します。ESI を持つ回線は回線の規則 (ifindex、名前、hardware address の一致) で戻るかどうかが決まり、interface が消えた回線は戻りませんが Ethernet Segment は戻ります。稼働中に interface を消したときも、消えるのは回線だけで Ethernet Segment は残ります
- `legacy` で BGP を有効にした起動では、peer の追加前に、local attach の Ethernet Segment の DF を選び直し (graceful restart が残すものを除きます。最後の項目を参照)、EVPN auto-advertise が有効で `rd` を持つものの RT4 を広告します (`es create` の後と同じです)
- state.json の Ethernet Segment または L2 headend の回線の ESI が、受け付ける形 ([srv6_bgp.md](srv6_bgp.md) の ESI の type ごとの並び) を満たさないときも起動は止まりません。どちらも data plane に戻しますが、警告に ESI を示します。Ethernet Segment は起動時の DF の選出と RT4 の広告を行いません (ほかの PE の RT4 を受信したときの DF の選出は通常どおり走ります。type 6 以上の ESI は GoBGP の受信側が通すためです)。`vinbero es delete` (回線は `hl2 delete`) で消して、正しい ESI で作り直してください
- `legacy` で `pin_maps` と BGP を有効にした `graceful_restart` では、前回の run が attach したまま残した program がこの 2 つの map を使っているとき (load ごとに `links/progs/` の下にもこの 2 つを pin します。[XDP program の attach](#xdp-program-の-attach) を参照)、中身を残します。record と DF 以外が一致する local attach の segment は `esi_map` の DF を保ち、`esi_peer_map` は前回の run が書いた member を保ちます。BGP の DF 選出は、そうした segment を、いずれかの peer から EVPN の End-of-RIB が最初に届くまで保持します。届かないときは restart の掃除 (`restart_time_sec`) までです。選出に使う RT4 が、それまでにすべて戻るとは限らないためです。保持している間の選出は、自 PE と受信した RT4 に加えて、前回の run が残した member と、operator が記録した DF でなければ前回の run が残した DF を候補に数え、その member を `esi_peer_map` に残します。そのため、まだ届いていない RT4 のせいで自 PE がより低い PE の代わりに DF になることはなく、split horizon も前の member を保ちます。受信した RT4 の member は足します。この run で RT4 を受けたあと取り下げられた候補は、どちらからも外れます。前回の run が残した DF が operator の記録した DF なら、operator の規則がほかの起動と同じくそれを保ちます (他の PE の RT4 が届くまで)。それ以外の記録した DF は、保持している間は効きません。保持が終わると、どの RT4 も戻さなかった member を消し、受信した RT4 から DF を選び直します。掃除の log は、掃除の時点でまだ保持していた segment の数を `evpn_segments_held` に出します。segment に `es create`、`es delete`、`es df-set`、`es df-clear` のいずれかを行うと、その segment の保持はすぐに終わります。起動時に `esi_peer_map` を一覧できないときは何も保持せず、ほかの起動と同じく DF を選び、保持が終わるはずだった時点で map を一覧し直します。自 PE の停止中に segment を離れた候補は RT4 を送らないまま候補に残り、それが最も低いときは、保持が終わるまで、その segment に BUM を転送する PE はありません。すべての RT4 を運ぶわけではない peer の End-of-RIB でも保持は終わります。各 PE が自分で RT4 を送る構成 (route reflector なし) の peer や、EVPN の経路を持たない peer です。それが DF である PE の RT4 より先に届くと、その RT4 が届くまで、ほかの起動と同じく自 PE がその PE と並んで BUM を転送することがあります。代わりにすべての peer の End-of-RIB を待つと、DF が消えた segment は `restart_time_sec` まで DF の無いままになります。ほかの起動 (graceful restart なし、BGP 無効、前回の load がこの map を pin していない downgrade の後など) では、state.json の DF を戻し、member を学習し直します。残す map は前回の run の program が転送に使っている map そのものなので、map を残した起動が途中で失敗すると、その program は復元が書いたとおりの `esi_map` (state.json の segment と、残した DF または記録した DF) と、それまでに BGP の applier が `esi_peer_map` に書いた member で転送を続けます。次の起動が両方を戻し直します

RPC は、`esi_map` と state.json の両方を書けたときだけ成功を返します。

- 作成 (上書きを含む): map に書いてから保存します。保存に失敗したら map を作成前の状態に戻し、ESI ごとのエラーを返します。DF の選び直しと RT4 の広告は保存の成功後に行います
- 削除: map から消してから保存します。保存に失敗したら entry を書き戻してエラーを返します。RT4 の取り下げは保存の成功後に行います
- 失敗した作成と削除 (map への書き込み、または保存と書き戻し) のあとは、BGP の applier が segment を map から読み直します。その間に受けた RT4 が、書き戻す前の entry を見たかもしれないためです。このとき DF は選びません。失敗した RPC で DF が変わらないようにするためです。ただし保存の間にその segment の DF の選出が走ったときは、書き戻しがその書き込みを消したので、applier が選び直します
- `df-set` / `df-clear`: map の DF を書き換えてから保存します。保存に失敗したら前の DF に戻し、`internal` を返します。その間に segment の DF の選出が走ったときは、失敗した作成と同じく選び直します。成功した `df-set` と `df-clear` の後も同じです
- BGP の経路は state file の書き込み中も適用します。DF の選出が待つのはこれらの RPC の map への書き込みで、保存は待ちません。RPC は `esi_map` と state file を 1 つずつ、前の RPC が保存した記録から書きます

map の書き込みと保存の間で daemon が強制終了すると、map を pin していてもいなくても、次の起動は state.json の内容で始まります。復元がすべての record を書き、record の無い entry を消すためです。成功を返していない作成は戻らず、成功を返していない削除は取り消されます。graceful restart では DF を保つので、成功を返していない `df-set` の DF が、その保持が終わるまで残ることがあります。

- `runtime_ethernet_segments` が無い state.json は、保存した Ethernet Segment が無いものとして読みます
- この版が知らない field を持つ記録、ESI (全 0 を含む)、address、`redundancy_mode` を解釈できない記録、同じ ESI の記録が 2 つある state.json は起動を拒否します
- この field を知らない版の vinberod は、field を読まずに起動し、次に state.json を書くときに消します。その版に戻す前に state.json を控えておき、Ethernet Segment は作り直してください

### VRF の ingress policy

`vinbero vrf policy` (`VrfSetPolicy`) で決めた ingress policy (default-deny と deny action) は `runtime_vrf_policy` に保存します。policy は daemon 全体で 1 つです。

```json
"runtime_vrf_policy": {"default_deny": true, "deny_action": "drop"}
```

- config file に `vrfs.default_deny` か `vrfs.deny_action` の key があれば、値が既定と同じでも policy は config のものです。そのとき `vrf policy` の変更はメモリと data plane には反映しますが保存せず、次の起動で config の値に戻ります。保存した policy があれば捨てて state.json から消し、warning を 1 行出します
- config が policy を書いていなければ、起動時に config の VRF を読んだ後、`ingress_vrf_map` と policy を書く前 (XDP attach より前) に保存した policy を戻します。attach の後の最初のパケットから戻した policy が効きます

RPC は、data plane と state.json の両方を書けたときだけ成功を返します。保存に失敗したら、メモリと data plane を前の policy に戻し、`internal` を返します。

- `runtime_vrf_policy` が無い state.json は、保存した policy が無いものとして読みます (config の値を使います)
- この版が知らない field を持つ記録、`deny_action` が `drop` / `pass` 以外の記録は起動を拒否します
- この field を知らない版の vinberod は、field を読まずに起動し、次に state.json を書くときに消します

Ethernet Segment、policy の保存も、binding と同じく、state.json の rename が済んだ後に directory の fsync だけが失敗した場合は、エラーを返しても file が新しい内容を持つことがあります。次に state.json を書いたときに、メモリの内容にそろいます。

### auto-advertise の service SID

**REPLACE-CSID locator の更新**。記録に保存するのは従来どおり SID のアドレスです。通常の再起動でも graceful restart でも、exporter は記録と一致する pin 済みの /128 を引き継ぎます。function までの prefix を登録し、次に /128 を hold の印を残さずに消します。印が残ると argument が 0 の packet が新しい prefix に届かないためです。途中で停止して両方の entry が残っても、次の起動で移行を終えます。保存済み SID の prefix を登録できないときは警告を出し、その SID だけ /128 と argument 長 0 を維持します。競合を解消するか map に空きを作ってから再起動すると、再び移行を試みます。

**旧版への切り戻し**。新版を止める前に対象経路の広告を取り消し、相手が古い経路を破棄するのを待ちます。service SID の prefix が消えたことを確認してください。旧版は /128 だけを自分の entry と認識するため、pin した短い prefix が残ります。graceful restart で相手が新しい argument 長の経路を保持している間は、旧版の /128 に一致しない 0 以外の index が届くことがあります。
uB6 に対応していない旧版は pin した entry を通常の End.B6.Encaps として扱うため、切り戻す前に `END_B6_ENCAPS_NEXT` と `END_B6_ENCAPS_REPLACE` の SID もすべて削除してください。

auto-advertise の exporter が作った L3 の End.DT4 / End.DT6 / End.DT46 と EVPN の End.DT2 / End.DT2M の SID は、対象の VRF 名 (EVPN では `bd_id` と VRF 名) とともに `service_sids` に SID の順で保存します。SID を作ると記録を足し、VRF の unbind や bridge の detach など明示的な無効化で記録を消します。daemon の通常終了 (`SIGTERM` 等) では記録を残すため、次回の起動でも同じ VRF / bridge domain に同じ SID 値を再割り当てします (`pin_maps` や `graceful_restart` の有無を問いません)。

```json
"service_sids": [
  {"sid": "fd00:1:1:10::", "vrf": "vrf-a", "behavior": "End.DT4"},
  {"sid": "fd00:1:1:11::", "vrf": "vrf-a", "behavior": "End.DT6"},
  {"sid": "fd00:1:1:12::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2"},
  {"sid": "fd00:1:1:13::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2M"}
]
```

起動時の扱いは次のとおりです。

- 通常再起動 (`graceful_restart: false`): 起動時に有効な VRF binding と bridge domain の保存済み SID を、ほかの割り当て (新規 VRF や plugin の復元) より先に locator 上で予約し、exporter がその SID で entry を作り直します。binding の `default_locator` を変えた場合や、別の固定 SID / plugin に function を取られている場合は新しい SID を採番して記録を更新します。起動後に無効になっていた VRF / bridge domain の古い記録は自動で整理します
- `graceful_restart: true`: End.DT4 / End.DT6 / End.DT46 は pin 済みの entry が残っている起動ではそのまま引き継ぎます (host の再起動後など bpffs が空のときは通常再起動と同じく保存済み SID で作り直します)。引き継ぐのは、記録の VRF の名前と behavior が一致し、その VRF の device の ifindex が entry の ifindex と一致するときだけです。EVPN の End.DT2 / End.DT2M も、bridge domain を有効にし直すときにそのまま引き継ぎます。引き継ぐのは、次の条件がそろうときだけです。behavior と locator が一致すること。`service_sids` に保存した記録が、その SID に同じ behavior と `bd_id` を記録していること。entry の `bd_id` と bridge の ifindex が、その bridge domain のものと一致すること。一致する entry が無い bridge domain には、pin 済み entry が無い起動と同じように、保存した SID を優先して割り当てます。End.DT4 / End.DT6 でも End.DT2 / End.DT2M でも、掃除の前に locator を force で消し、同じ名前で別の prefix や構成の locator を作り直したときは、新しい locator が自分の SID として持たない前の SID は引き継がず、新しい locator から割り当てます。前の SID は掃除で消します。同じ prefix と構成で作り直した locator は、残っている entry の function を取り込むので、SID を引き継ぎます device の照合対象は予約できて記録が一致する SID だけです。対象外の entry は掃除まで転送を続けることがあります。
- 前回の End.DT2 / End.DT2M の entry のうち、`bd_id` と bridge の ifindex の組がどの bridge domain のものでもなくなったものは、起動時に直ちに削除を試みます (`graceful_restart: true` かつ pin 済み entry がある起動)。bridge を作り直した場合などです。消すのは、この起動の bridge domain を有効にする前です。その ifindex の device は無くなったか、別の bridge domain のものなので、削除後は相手の stale の経路がその SID に送る packet は、そこに decap されず、drop されます。消した SID ごとに、warning `graceful restart: the bridge domain an L2 service SID of the earlier run was minted for no longer has the bridge device it decaps into; removing the SID now` を log に出します。locator が登録されていない entry と、同じ behavior と `bd_id` の保存した記録が無い entry は、この確認をせずに掃除まで残します。EVPN を export しなくなった bridge domain の entry など、引き継がれなかった残りの End.DT2 / End.DT2M も掃除まで残します
- 起動時に、記録の VRF が無いか、その VRF の device が entry と別の ifindex になっていれば (`graceful_restart: true` かつ pin 済み entry がある起動)、その SID をすぐに消します。その ifindex の device は、別の VRF のものか、どの VRF のものでもないためです。削除後は相手の stale の経路がその SID に送る packet は、別の VRF に decap されずに落ちます。log に `graceful restart: the VRF a service SID of the earlier run was minted for no longer has the device it decaps into; removing the SID now` を SID ごとに 1 行出します。消せなかった SID は掃除まで残しますが、どの VRF も引き継ぎません
- `service_sids` を持たない state.json から起動したときや、記録を書けないまま daemon が止まったときは、SID に記録がありません。`graceful_restart: true` では記録の無い SID をどの VRF も引き継がず、新しい SID を作って広告し、前回の SID は掃除で消えます。log に `graceful restart: no record names the VRF of a service SID of the earlier run` を SID ごとに 1 行出します
- 記録の書き込みに失敗しても、SID の作成と削除はそのまま進みます。warning を出し、記録の変更はメモリに残して、次に state.json を書くときに書きます
- この版が知らない field を持つ記録は起動を拒否します。SID、VRF / `bd_id`、behavior を解釈できない記録は warning を出して読み飛ばします
- `service_sids` 自体を知らない古い版の vinberod はこの field を読まずに起動し、次に state.json を書くときに消します。`service_sids` は読むが `bd_id` を知らない版へ downgrade する場合、EVPN の記録 (`bd_id` 付き) が含まれると起動時に未知の field として拒否されるため、downgrade 前に `service_sids` から EVPN の記録を取り除くか state.json を控えてください

`graceful_restart: true` で pin 済みの entry と link が残っている間、daemon が止まっている間は前回の program が前回の entry で転送を続けます。その間に別の VRF が同じ ifindex で作られると、起動して SID を消すまでは、その SID あての packet はその VRF に decap されます。

### operator の BGP 広告・MUP・local SR Policy

API から登録した以下の BGP 制御状態は、`pin_maps` の有無にかかわらず `state.json` に保存します。

- `runtime_sr_policies`: `SrPolicyCreate` / `SrPolicyUpdate` で登録した local SR Policy (`advertise: true` の有無と route target を含む)。`SrPolicyDelete` で消えます
- `runtime_mup_routes`: `MupCreate` / `MupUpdate` で登録した local MUP 経路 (ISD / DSD / T1ST / T2ST)。`MupDelete` で消えます
- `runtime_bgp_routes`: `BgpRouteService` (`bgp advertise-vpn` / `advertise-unicast` / `advertise-sr-policy` / `advertise-evpn-*` / `advertise-mup`) で手動広告した経路。対応する `bgp withdraw*` で消えます

挙動は次のとおりです。

- 起動時の復元は `--bgp-enabled` で起動したときだけ行い、GoBGP speaker の起動・locator / VRF binding / cplane plugin の復元が終わった後、BGP neighbor への接続 (`addBGPPeersThenListen`) の前に実行します。これにより、ピア接続直後の初回 Update / End-of-RIB より前にすべての経路が RIB へ載り、再起動後も `sr-policy list` や `mup list`、および `withdraw` / `delete` RPC がそのまま使えます
- `--bgp-enabled` なしで起動したときはこれらの field に触れず、`state.json` 上の記録をそのまま保持します
- RPC は、すべての entry を処理した後に `state.json` を 1 回だけ保存します。作成・更新 RPC は entry ごとに applier・GoBGP・メモリへ反映してから保存します。この保存に失敗した場合は、その RPC のすべての entry の変更を新しいものから順にメモリ・applier・GoBGP でロールバックし、何かを変更した entry ごとにエラーを返します。削除・withdraw RPC は記録をメモリから消して保存し、そのあとで経路を withdraw します。この保存に失敗した場合は何も withdraw せず、経路を withdraw するはずだった entry と記録を消すはずだった entry ごとにエラーを返します。保存のあとで withdraw に失敗した entry は記録を戻し、RPC はもう一度保存します。削除・withdraw RPC で、同じ RPC の前の entry と同じ鍵を指す entry は何もせず、前の entry と同じ結果を返します。`SrPolicyDelete` では、前の entry が削除できていれば、その policy がないというエラーを返します
- client が request を取り消したり期限が過ぎたりすると、まだ処理していない entry は処理せず、そのことを示すエラーを返します。それまでに処理した entry は保存します。RPC の途中で vinberod が止まると、その RPC の変更は失われることがありますが、それより前に保存したものは失われません。RPC の処理中、`MupService`、`SrPolicyService`、`BgpRouteService` の経路を変更するほかの RPC はその終わりを待ちます。一覧の RPC は待たず、それまでに処理した entry を表示します。あとで保存に失敗してロールバックされる entry も表示します
- これらの field にこの版が知らないキーが含まれる場合、他の runtime record と同じく起動を拒否します
- 以前の版は T1ST を TEID ごとに保存したので、同じ {RD, prefix} の記録が `runtime_mup_routes` や `runtime_bgp_routes` に複数残っていることがあります。起動時の復元はそのうち、戻せた記録のうちファイルで最後のもの (記録は RD、prefix、gNB の endpoint、TEID の順に並んでいます) だけを戻し、それより前の記録を、残した記録の TEID とともに warning の log に出して `state.json` から消します。戻せなかった記録は消しません。以前の版の再起動で広報に残ったのも、この記録です。最後に広報した TEID とは限りません。`mup create` と `bgp advertise-mup` の両方に同じ鍵の経路が残っていれば、以前の版の再起動で広報に残った方を残します。`bgp advertise-mup` の経路を戻せたらそちらを、戻せなければ `mup create` の経路を残し、もう一方を warning の log に出して消します (両方に残すと、どちらの削除 RPC も相手の経路として拒否します)
- 以前の版は、`teid_len` より後ろのビットだけが違う 2 つの T2ST も別の記録にしていました。今は 1 つの経路なので (`teid_len` より後ろのビットは 0 にします)、起動時の復元は上の T1ST の記録と同じく扱います。ファイルで後にあり戻せる方を戻し、その前の記録を log に出して消します
- MUP 経路の記録は、route target が要求で指定されたもの (`route_targets_from: request`、`route_targets` に保存) か、VRF binding から取るもの (`route_targets_from: binding`、`route_targets` は空) かを持ちます。binding から取る経路は、起動時にそのときの binding から route target を求めます。以前の版の記録はこれを持たず、binding から取った route target も `route_targets` に保存しています。起動時の復元は、その `route_targets` が binding のそのときの export RT と同じなら binding から取るものとし、違えば指定されたものとして、`state.json` をこの形で書き直します。指定した route target がたまたま binding のものと同じだった経路は、以後 binding に追従します。固定したいときは、route target を指定して `mup update` (または `bgp advertise-mup`) で送り直してください。この版が書く MUP 経路の記録はすべて `route_targets_from` を持ちます。以前の版が知らないキーなので、以前の版はこの版が書いた `state.json` で起動しません
- `next_hop` を指定しない `mup create` の経路は `bgp.global.next_hop` で広報し、その記録には next hop を保存しません。そのため、`bgp.global.next_hop` を変えて再起動すると新しい next hop で広報します (`mup list` は広報している next hop を表示します)。`mup list` の出力をそのまま `mup update` に送ると、表示された next hop で固定します。以前の版の記録はその next hop を保存しているので、そのまま使います。`bgp.global.next_hop` に追従させるには、`next_hop` を指定せずに `mup update` で送り直してください
- ISD は SID Structure を、DSD は End.DT* の behavior を、SID を覆う SID function から取ります ([広報の wire format](srv6_bgp.md#広報の-wire-format))。`pin_maps.enabled: false` では `sid create` で作った SID function は再起動で消えるので、復元した経路は SID function を作り直すまで locator 由来の構造 (DSD は address の family の End.DT4 / End.DT6) で出ます。SID function を作り直すと、その function から導いた値で経路を広報し直します

### runtime の BGP peer・policy・IRB

API から登録した BGP の peer と policy の状態、および IRB も、`pin_maps` の有無にかかわらず `state.json` に保存します。

- `runtime_bgp_peers`、`runtime_bgp_peer_groups`、`runtime_bgp_dynamic_neighbors`: `PeerAdd` / `PeerUpdate`、`PeerGroupPut`、`DynamicNeighborAdd` で追加した peer、peer group、dynamic neighbor の範囲。`PeerEnable` / `PeerDisable` で設定した admin state も含みます。`PeerDelete`、`PeerGroupDelete`、`DynamicNeighborDelete` で消えます。認証は参照 (`file:` / `env:`) として保存し、secret そのものは保存しません
- `runtime_tcp_ao_keychains`: `TcpAoKeychainPut` で登録した TCP-AO keychain と、その master key への参照。`TcpAoKeychainDelete` で消えます
- `runtime_bgp_defined_sets`、`runtime_bgp_policies`、`runtime_bgp_policy_assignments`: `BgpPolicyService` で登録した defined set、route policy、policy assignment
- `irbs`: `VrfIrbAttach` で bridge domain に付けた IRB (L3 VRF、anycast gateway の MAC とアドレス、mode、ARP / ND suppression)。`VrfIrbDetach` で消えます

挙動は次のとおりです。

- BGP の記録は `--bgp-enabled` で起動したときだけ、GoBGP speaker の起動後、listen の前に復元します。順序は defined set、policy、policy assignment、続いて keychain、peer group、peer、dynamic neighbor の範囲です。`--bgp-enabled` なしで起動したときは、これらの field をそのまま保持します。IRB は毎回の起動で、使う bridge と VRF の後に復元します
- BGP の peer、peer group、dynamic neighbor の範囲、keychain、defined set、policy、policy assignment のうち、config file が同じ名前、アドレス、prefix で宣言するようになったものは config から取り、保存済みの記録は警告を出して消します
- 使えない記録があると起動を拒否します。この版が知らないキー、parse できない値、この起動で組み込む記録の解決できない認証の参照、設定できない IRB です。エラーは記録を示すので、`state.json` で直すか消してから起動し直してください。keychain が `send_id` を持たない peer を保存する変更は API が拒否します。`TcpAoKeychainPut` は peer や peer group が使う `send_id` を落とす key を拒否し (pending の peer も含みます)、`TcpAoKeychainDelete` は使用中の keychain を拒否します
- 保存した peer、peer group、dynamic neighbor の範囲が、この起動に無いものを挙げているときは、起動を拒否せずにその記録を外し、記録ごとに warning を 1 つ出します。無いものとは、peer group、TCP-AO の keychain や使う `send_id`、family (`bgp.global.opaque_families` から消えた opaque family)、peer group が挙げる policy、認証や import の保護が peer や範囲に合わなくなった peer group です。外した peer group に属する peer や範囲も外します。こうした記録は保存した時点では正しかったものです。記録は `state.json` に残り、挙げるものがある最初の起動で加わります。それまでは `vinbero bgp peer`、`bgp peer-group`、`bgp dynamic-neighbor` の `list` が `pending` と理由を示し、削除はできます。GoBGP には pending の peer のアドレスを administratively down の neighbor として登録し、そのアドレスは dynamic neighbor の範囲に取られません。pending の peer を削除すると、この neighbor も消えます。config file や API の dynamic neighbor の範囲が pending の範囲を含むときは、その範囲も待ち、`list` の行と warning に理由を示します。pending の範囲のアドレスを自分の peer group に入れないためです。pending の peer や pending の assignment (後述) のアドレスを保持する neighbor を登録できなかったときは、そのアドレスを含む範囲も同じく待ちます。これらの条件がすべて解消した後、最初の起動で範囲を GoBGP に登録します。
  pending の範囲、登録を待つ範囲、保持できなかったアドレスのいずれかを含む範囲は追加できません。
  config file の範囲が登録を待つ間、その peer group に対する `PeerGroupPut` と `PeerGroupDelete` は拒否されます。
  GoBGP は未登録の範囲と変更後の peer group の組み合わせを検証できず、組み合わせに問題があると次回の起動に失敗するためです。
  不足している設定を戻すか、pending の記録を削除し、vinberod を再起動してから peer group を変更してください。
  pending の peer は update、enable、disable、reset ができず、pending の peer group には peer も範囲も加えられません。pending の peer group に `PeerGroupPut` すると置き換えて組み込みます。その peer group の pending の peer と範囲は次の起動まで待ちます。config file の peer や範囲が pending の保存済み peer group を挙げているときは、これまでどおり起動を拒否します。config file の peer group が pending の保存済み policy を挙げているときも起動を拒否します。エラーは無い peer group や policy を示します
- この起動に無い defined set や family を挙げる保存した policy と、無い policy や pending の policy を挙げる保存した policy assignment も、組み込まずに記録ごとに warning を 1 つ出します。記録は `state.json` に残り、挙げるものがある最初の起動で組み込みます。それまでは `vinbero bgp policy list` と `bgp policy assign list` が `pending` と理由を示し、削除はできます。`BgpPolicyPut` と `BgpPolicyAssignmentSet` は pending の記録を置き換えて組み込みます。pending の policy を挙げる assignment は作れません。pending の assignment は、保存した default action が accept でも何も通しません。warning は向き、対象、無い policy を示し、保存した assignment はそのまま残ります。
  - peer のアドレスを対象とする pending の assignment は、pending の peer と同じようにそのアドレスを閉じたまま保持します。そのアドレスの peer は administratively down で追加し、peer の無いアドレスにはローカル ASN の administratively down の neighbor を登録します。この neighbor のアドレスは dynamic neighbor の範囲に取られません。`vinbero bgp peer list` はその assignment をそのアドレスの pending の理由として示します。pending の peer の行にも示し、その peer は administratively down と示します。そこの peer の update、enable、disable、reset、削除と、そのアドレスへの peer の追加はできません。ほかの peer には何も影響しません
  - link-local アドレスを対象とする pending の assignment と global の assignment は、代わりに、それが効く peer についてその向きの経路をすべて拒否します。unnumbered の peer のアドレスは起動の後にわかり、global の assignment はその向きの assignment が peer にも peer group にもないときに効きます
  - 記録を削除せずに復旧するには、不足している policy や peer group を config file か API (`vinbero bgp policy put` または `vinbero bgp peer-group put`) で追加し直し、vinberod を再起動します。
    起動時に記録を組み込むまでアドレスを保持するので、その間に別の session が入り込むことはありません。
  - pending の peer を削除して登録し直す場合は、**先に接続相手を止めるか、そのアドレスを含む dynamic neighbor の範囲をすべて削除してください**。
    範囲が残っていると、削除から再登録までの間に接続を再試行した相手をその範囲が取り込みます。
    API で追加した範囲は `vinbero bgp dynamic-neighbor delete` で削除します。config file で宣言した範囲はファイルから削除し、vinberod を再起動します。
    1. そのアドレスで pending の assignment をそれぞれ設定するか削除します (`vinbero bgp policy assign set` または `delete`)。
       変更を保存してから、その向きの保持を解きます。どちらの向きの保持が残っているかは一覧で確認できます。両方向とも pending でなくなると、assignment による保持が解けます。
       変更の保存後にアドレスを保持する neighbor を削除できなかった場合、RPC の応答には、次の起動までアドレスが閉じたままになると表示されます。
       既存の peer の enable を確認できなかったと表示された場合は、peer の状態を確認します。まだ administratively down なら、peer を enable するか vinberod を再起動してください。
    2. pending の peer 自身によるアドレスの保持は続いています。その peer を削除し、必要なら登録し直してから、接続相手の動作を再開するか範囲を元に戻します。
  - policy を入れ直しても、それを挙げる pending の assignment は次の起動まで保持や拒否を続けます
- runtime の peer への RPC が失敗したときは、GoBGP も記録の内容に戻します。GoBGP が変更を受け付けた後で、その後の手順 (policy の override、admin state を待つ 2 秒) が失敗した場合です。失敗した `PeerAdd` は peer を GoBGP から消し直し、失敗した `PeerUpdate` は前の設定を、失敗した `PeerEnable` / `PeerDisable` は前の admin state を戻します。戻すのにも失敗したときはエラーを log に出します。失敗した `PeerUpdate` の間に GoBGP から消え、足し直せなかった peer は記録も消えます。config で宣言した peer への `PeerEnable` / `PeerDisable` は何も保存せず、失敗しても admin state は GoBGP にあるままです。`PeerAdd` は、実行中に client が待つのをやめても最後まで行います
- policy assignment の変更の後の soft reset が失敗した場合 (間に dynamic neighbor の session が切れた場合など)、変更そのものは効いているので保存し、RPC は reset のエラーを返します。reset は `vinbero bgp peer reset --neighbor <peer> --direction soft-in` (または `soft-out`) でやり直してください。global の assignment では peer ごとに行います
- `do_soft_reset_in` を付けた `PeerUpdate` (`vinbero bgp peer update --do-soft-reset-in`) は、更新が inbound の soft reset を要するとき (peer の policy が、GoBGP がその peer を最後に追加または更新したときに保存したものと違うと GoBGP が答えたとき。それ以降に policy assignment を変えた場合や、export policy だけが変わった場合もそう答えますが、余分な reset に害はありません) に、その reset も行い、`needs_soft_reset_in: false` を返します。付けなければ reset は行わず、`needs_soft_reset_in` で要否を返します。その reset だけが失敗したときは、更新そのものは効いているので、戻さずに保存し、RPC は reset のエラーを返します。reset は `vinbero bgp peer reset --neighbor <peer> --direction soft-in` でやり直してください。outbound 側はどの更新でも reset しません。更新で peer の export policy が変わったとき (別の peer group にしたときなど) は、その peer へ広告済みの経路は `vinbero bgp peer reset --neighbor <peer> --direction soft-out` をしてはじめて評価し直されます。`needs_soft_reset_in` の値によりません
- これらの field より古い vinberod (v0.1.1 以前) は、これらを読まず、次に `state.json` を書くときに消します。そうした downgrade の前に `state.json` の写しを取ってください
- `runtime_bgp_peers` の記録に `passive_set`、`ebgp_multihop_set`、`add_paths_receive_set` のいずれかがあると、前の版の vinberod は起動しません。
  downgrade の前に vinberod を止め、`state.json` の写しを取ってから、記録からこれらのキーを取り除いてください。
  前の版では `passive: false` と `ebgp_multihop: 0` は peer group の設定を引き継ぎ、ADD-PATH receive は `families` を省略したときだけ引き継ぐため、該当する peer の設定を確認してください。

### 1 つの host で複数の vinberod

1 つの host で複数の vinberod を動かすときは、`settings.state_path` をそれぞれ別にします。`settings.pin_maps.path` も別にします。`pin_maps` を無効にしていても、起動時にこの path の下の `links/` に残った link を外し (`graceful_restart` が無効のとき)、そこに pin された制御 map を消すためです ([`pin_maps.enabled: false`](#pin_mapsenabled-false-default))。同じ file を共有すると、ほかの daemon の回線を自分の interface と照合して消し、ほかの daemon の locator、Ethernet Segment、policy を自分のものとして戻します (examples は daemon ごとに別の file を使います)。plugin の記録も別にします。XDP / TC plugin の記録は state file と同じ directory の `xdp-plugins/` に置くので、plugin を登録する daemon では `settings.state_path` を directory から分けます。control-plane plugin の記録は `settings.cplane_plugins.path` で分けます。この 2 つの directory には lock を取りません。

control plane plugin の store は登録時の scope に `observe` と `advertise_prefixes` を保存します。
host の観測か `advertise_prefixes` を指定すると manifest version 7 を使います。
`publish` capability か `plugin:` の観測を指定した場合は、host の観測と併用していても version 9 が必要です。
保存した version を読めない古い daemon は登録を復元せず、ディスク上の grant をそのまま残します。
再起動時に vinberod はその時点の quota、locator、ほかの owner の grant と照合します。
競合した plugin は復元せず、`vinbero plugin cplane stats` に理由を表示します。
graceful restart の有無にかかわらず、新しい instance には host がその時点の観測値を渡します。
link、kernel の経路、BGP session の snapshot は store に残しません。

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

- **daemon 終了 = map 消滅 = データ消滅**
- 次回起動時は空の map でスタート
- 既存エントリの引き継ぎは一切なし
- クライアント側 (API caller) が残りの状態を保持している前提
- SID の保留 (`settings.sid_hold_time_sec`) も daemon の終了で終わり、次の起動は 1 つも見つけない。保留時間を設定していれば、vinberod は起動時に warning を出す ([configuration.md](configuration.md#settingssid_hold_time_sec))
- 以前に `pin_maps.enabled: true` で動いた起動が `pin_maps.path` に pin したまま残した制御 map (`pinnedControlMaps`、`pinnedRebuiltMaps`、`sid_function_ident_map`) は、起動を終えた時点 (RPC server が listen した時点) で消して log に出す。この起動が変えた内容はその pin に届かないので、残すと後で `pin_maps.enabled: true` にした起動がこの起動より前の状態を、この間に消した entry も含めて取り戻してしまう。後で `pin_maps.enabled: true` にした起動は空の map から始まる。起動を終える前に失敗した起動は pin を残すので、その後で `pin_maps.enabled: true` に戻せば pin した状態を引き継ぐ (前の起動の link は、次に述べるとおりそれでも外す)。`links/` の directory はそれ自体の扱いに任せる。その link は起動の最初に外す ([graceful restart](#graceful-restart))。外せなかった link の program は、load されたときの map を使い続ける。消せない pin があっても daemon は止めない。warning が path を示すので、`pin_maps` を有効に戻す前にその pin を手で消す

大量の SID を扱う運用では外部 DB / etcd / Kubernetes CRD 等に正本を置き、daemon 起動時に一括再投入する "external SoT" モデルが向きます。

### `pin_maps.enabled: true`

cilium/ebpf の `PinByName` で、対象の制御 map (`pkg/bpf/bpf.go` の `pinnedControlMaps`) を `<path>/<map_name>` に pin します (`path` はデフォルト `/sys/fs/bpf/vinbero` で、設定した値をそのまま使います)。絶対 path なら `/sys/fs/bpf/vinbero/sid_function_map` のようになり、相対 path は vinberod の working directory からの path になります。その場所が bpffs でなければ、pin に失敗して load がエラーになります。

`esi_map` と `esi_peer_map` (`pinnedRebuiltMaps`) も同じように pin します。中身は graceful restart 以外の起動のたびに組み立て直すので ([Ethernet Segment](#ethernet-segment))、[互換条件](#pin-の互換条件) を満たさない pin は、起動を止めずに警告を出して消し、map を新しく作ります。

挙動:
- **daemon 起動時**: pin dir に map が無ければ新規作成して pin、既にあれば [互換条件](#pin-の互換条件) を確かめて既存 map を reuse
- **daemon 終了時**: ユーザ側 FD は閉じるが、bpffs の pin が FD を保持しているため **kernel map は生き残る**
- **daemon 再起動**: 同じ pin dir を指定すれば、前回書き込んだエントリは全部見える

```yaml
settings:
  pin_maps:
    enabled: true
    path: /sys/fs/bpf/vinbero
```

前提: `/sys/fs/bpf` が bpffs でマウントされていること (`mount -t bpf bpf /sys/fs/bpf/`)。netns 内で動かす場合はその netns の mount namespace でも同様にマウントが必要。

### pin しない map

以下は永続化対象外です:
- `stats_map`, `slot_stats_*` (5 本): カウンタは再起動でリセットするのが自然
- `scratch_map`, `tailcall_ctx_map`: per-CPU の ephemeral 一時領域
- `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `service_return_progs` (PROG_ARRAY): プログラム FD が毎回異なるので、次の process が引き継ぐ形では pin しない。`graceful_restart` では、attach したまま残る program のために、5 つとも load ごとの名前で pin する ([XDP program の attach](#xdp-program-の-attach))
- `ecmp_live_map`: prober の生死判定は意図的に pin しません。restart 前の古い判定が path を blackhole しないよう、prober が再登録するまでは miss = 全 path live に倒します
- `local_prefix_v4_map`, `local_prefix_v6_map`: VRF の connected prefix と自分のアドレスは、起動のたびに program の attach (graceful restart では device の引き継ぎ) の前に kernel の table から読み直します ([vrf.md](vrf.md#connected-prefix-と自分のアドレス))

### in-memory の採番と pin された参照

pin されるのは map だけで、control plane 側の採番状態は再起動で消えます。`sr_policy_map` の policy_id は applier が in-memory に採番しますが、その id を参照する `headend_*_map` のエントリは pin で生き残ります。素朴に 0 から採番し直すと、生き残ったエントリが指す id を新しい policy に割り当ててしまい、その prefix が無関係な policy の transport SID list に steer されます。BGP が再広告してエントリを上書きするまで誤転送が続きます。

そこで applier は起動時に `HighestSRPolicyIDInUse` で、pin された状態がまだ参照している最大の policy_id を調べ、その上から採番を再開します。参照元は 2 つあります。`sr_policy_map` の key は install 済み policy を示し、`headend_v4/v6_map` のエントリと `ecmp_path_map` の path が持つ policy_id は実際の参照を示します。誤転送を防ぐうえで本質的なのは後者です。policy が withdraw 済みで `sr_policy_map` に entry が無くても、headend 側が id を指したままなら再利用は危険だからです。ECMP group の path はそれぞれ自分の policy_id を持ち、group の headend エントリが写すのは最初の path の policy_id だけなので、2 番目以降の path だけがその id を参照していることがあります。

`graceful_restart` なしでは、生き残った id は使い切りで、対応する policy が再広告されると新しい id を取ります。`graceful_restart` では {color, endpoint} と policy_id の対応を `state.json` に保存し、再び受け取った policy は保存した id を取り戻します。id は uint32 なので枯渇は実質問題になりません。

`--bgp-enabled` で `graceful_restart` なしの起動では、前回の `sr_policy_map` の entry を BGP の applier を作るときに消します。起動処理が前回の trigger と ECMP group を消した後で、経路が届く前です。`headend_v4/v6_map` の trigger か `ecmp_path_map` の path がまだ指している entry は使われているので残します。消せなかった entry は [書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行) の仕組みで消し直します。起動時に map を読めなかったときは、消す処理全体をその仕組みでやり直します。起動処理が消せなかった前回の ECMP group も同じ再試行で消し (その id は新しい group に渡しません)、そうした group が残らず消えた後で、その path だけが指していた entry も消します。これが無いと、再起動のたびに policy 1 つにつき 1 entry が残り、数回の再起動で `sr_policy_map` (`sr_policy.capacity`) が埋まります。`graceful_restart` では、entry は掃除まで残します ([graceful restart](#graceful-restart))。BGP を無効にした起動では次の `--bgp-enabled` の起動まで残りますが、起動処理が BGP の trigger を消すので、その間に entry を指すものはありません。

### pin の互換条件

起動時に pin dir に同じ名前の map があると、Vinbero はそれを使う前に、この build が宣言する map と次の 5 点が一致するかを確かめます。

- map の型
- key のサイズ
- value のサイズ
- `max_entries`
- flags

移行後も不一致が残ると起動できません。entry を別の layout に変換することはありません。`sid_function_owner_map` の違いが容量不足だけで、他の制御 map の pin に互換性があるか移行できる場合は、ロード前に拡張します。縮小はできません。flag の違いが `BPF_F_RDONLY_PROG` の追加だけの場合は [`BPF_F_RDONLY_PROG` への移行](#bpf_f_rdonly_prog-への移行) を参照してください。`esi_map` と `esi_peer_map` は起動時に再構築するので、互換性のない pin を作り直せます。エラーには合わない map の名前と pin dir、cilium/ebpf が報告する差分 (例: `KeySize: 8 changed to 12`) が出ます。

```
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

1. この instance が使う設定ファイルで、元の値を控えてから `settings.graceful_restart.enabled` と `settings.graceful_restart.long_lived.enabled` を両方とも手で `false` に変えます。long-lived graceful restart だけが有効なままだと、link を外す前に設定の検査で止まります。`settings.pin_maps.path` は前回使った値のままにします。
2. 自動で再起動しないようにし、この instance がまだ動いていれば停止します。動いたままでは、別の process を起動しても lock を取れず、link を外せません。`<settings.pin_maps.path>/links/` にある XDP と TCX の pin ごとに `bpftool link show pinned <path>` で前回の link ID を控えます。変更した設定ファイルで `vinberod` を一度起動します。起動時に pin の互換性を調べる前に、前回の XDP と TCX の link を外す処理が走ります。link が外れると前回の program による転送が止まります。その後、pin の不一致で起動に失敗することがあります。
3. `<settings.pin_maps.path>/links/` に前回の `xdp_*` と `tcx_*` の pin が残っておらず、`bpftool link show` にも前回の link が出てこないことを確認します。link の取り外しや前の世代の解放に失敗した記録が log にないかも調べます。確認できないときやエラーがあるときは、**ディレクトリを消さずに**原因を取り除いてください。起動に失敗しただけでは link が外れたかどうかは分かりません。
4. 自動再起動を無効にしたまま、一時的に起動した `vinberod` を止めます。graceful restart が無効でも、この起動で BUM の map を pin することがあります。停止時の log で解放に失敗していないか調べ、`links/progs/<id>/bum_flood_map` の pin が残っていないことを確認します。解放に失敗したときや pin が残っているときは、ここで作業を中断し、次の起動で掃除をやり直せるようにディレクトリを残します。
5. `settings.pin_maps.path` が指すディレクトリがこの instance 専用であることを確認し、そのディレクトリだけを削除します。
6. 2 つの設定と自動再起動の設定を元に戻し、運用する設定で `vinberod` を起動します。RPC や `vinbero` で入れた entry と plugin の宣言を入れ直してください。BGP 由来の entry は session が上がって経路を受け直すと戻ります。

### BD peer の index

`bd_peer_map` の index は範囲ごとに役割が決まっています (0〜31 が flood slot、32〜63 が Ethernet Segment の peer、64〜127 が RT2 などの unicast だけの peer。[bum_mode.md](bum_mode.md#flood-slot-と-bd-の-node-数))。key と value の形は同じなので、[互換条件](#pin-の互換条件) では違いを検出できません。そこで起動時、XDP の attach の前に次を行います。

flood slot と RT2 の peer が 0〜7 を共有し、Ethernet Segment の peer を 8〜39 に置く配置で書かれた pin も、同じ手順で扱います。その配置の Ethernet Segment の peer は ECMP group を持ちます (`HEADEND_FLAG_FLOOD_EXCLUDE` も立っています)。flood slot に ECMP group を持つ peer を書くものはほかにありません。

1. BGP を有効にした起動では、BGP の applier が書いた EVPN の FDB と peer を消します (index に関係なく owner で判断します。前回の起動と `bgp.global.local_asn` が違えば、前回の ASN の applier の分も消します)。BGP を無効にした起動でも、BGP の applier の owner を持つ entry が残っていれば、どの ASN の分も同じく消します。あわせて、Ethernet Segment の peer の範囲 (32〜63) から、owner の無い peer とそれを指す FDB を消します。8〜31 では、ECMP group を持つ peer (その配置の Ethernet Segment の peer) だけを同じ規則で消し、ほかの peer は flood slot の peer として残します。消した peer を指していた学習済みの MAC (owner が無く static でない remote の FDB) も消します。この MAC は、BGP を無効にした起動でも毎回消します。残すと、同じ index に後から入る別の peer (別の PE の flood peer など) へ既知 unicast が届くためです。`graceful_restart` を有効にして BGP を有効にした起動では、同じ ASN の applier の entry を掃除まで残します ([graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry))。8–31 にある Ethernet Segment の peer のうち、同じ ASN の applier のものと owner の無いものは、この起動でも消します。それを指す FDB も消します。残した peer を指す学習済みの MAC は peer とともに残し、存在しない peer を指すものだけを消します。
2. BGP の有無にかかわらず、flood slot (0〜31) に ECMP group を持つ peer が残っていれば、起動を拒否します。BGP の applier 以外の owner を持つ peer や、BGP を無効にした起動で、BGP の applier の entry がほかに無いときに残った owner の無い peer で、推測では消しません。エラーには BD、index、group、owner が並びます。

```
the pinned bridge-domain maps hold Ethernet Segment peers in the flood [0, 32) range (1 in all): peer {bd 300, index 10} with ECMP group 81 (no owner). ...
```

owner の無い peer なら、BGP を有効にして起動すると 1 の規則で消えます。それ以外は[pin した map の作り直し](#pin-した-map-の作り直し)の手順に従ってください。operator の peer (`vinbero peer create`) と plugin の flood peer は、どの slot にあっても flood slot のまま使われ続けます。

flood slot の集合を持つ map (`bd_flood_slots_map`、`bum_slots_map`) は pin しません。起動時に `bd_peer_map` と devmap の組み立てから作り直します。

### Aux index の allocator recovery

pin 有効時は特に重要なメカニズム (`pkg/bpf/maps.go::RecoverAuxIndices`):

Phase 2 で `aux_owner_map` (BPF ARRAY map) を `sid_aux_map` と同じ keyspace で導入しました。各 index に対し owner タグ (`builtin:v1` か `plugin:v1:<mapType>:<slot>`) を持ち、`pinnedControlMaps` の一員として pin されます。

起動時のフロー:

1. `aux_owner_map` を iterate して owner を再構築します。**独立 PluginAux も復元される**ため、SID に bind されていない索引も daemon 再起動を跨いで生存します。
2. builtin の action (`EndpointPluginBase` 未満) を持つ `sid_function_map` の entry が参照する aux index に、`builtin` の owner タグが付いているかを確かめます。付いていない index が 1 つでもあれば起動を拒否します。

builtin の action を持つ entry の aux は必ず vinberod が割り当て、割り当てる前に `aux_owner_map` に owner タグを書きます。タグが無いのは `aux_owner_map` からタグが失われたときです。SID が参照している plugin の aux を解放できた以前の版では、その index を後で得た builtin の SID のタグが、元の SID の削除で消えることもありました。どちらの場合も起動を止めます。

plugin の範囲の action を持つ entry は確かめません。action からは aux の owner が分からないためです。control-plane plugin の local SID は plugin の slot を action に持ちますが、その aux は vinberod が割り当てます。

plugin の範囲の entry が、タグの無い index や、ほかの entry も参照している `builtin` の index を参照していることがあります。SID が参照している plugin の aux を解放できた以前の版が残した状態です。このような index は `reserved` の所有として復元します。空きに戻すと別の SID に渡り、元の SID を削除したときにその SID の aux が消えるためです。また、control-plane plugin の SID をこの index のまま引き継ぐと、その decap の grant をもう一方の SID も使えるので、引き継ぎません。plugin が宣言し直した SID は新しい index で作り直し、drain 中だった SID は grant を持たないまま、peer の経路を保持する期間が過ぎてから外します。`reserved` の index は SID の削除でも `vinbero plugin aux free` や `purge` でも解放せず、`aux_owner_map` にも書きません。起動のたびに entry から決め直すので、参照する SID がすべて無くなった後の最初の起動で空きに戻り、`builtin` のタグを持ち、参照する SID が 1 つになった index は `builtin` に戻ります。`vinbero plugin aux list` では owner が `reserved` と表示されます。`reserved` の index の数だけ空きが減るので、`sid_function` の capacity に余裕が無い node では、起動の途中で SID を作れずに失敗することがあります。この失敗は RPC server の起動より前に起きるので、RPC では SID を削除できません。設定にある SID を減らして (VRF の binding をいったん外すなど) 起動し、`reserved` の index を参照している plugin の範囲の SID を削除してから、設定を戻して vinberod を起動し直してください。設定から外せる SID が無いときは、[pin した map の作り直し](#pin-した-map-の作り直し)の手順に従い、plugin の範囲の SID を作り直します。

以前は `aux_owner_map` が空のとき、action が plugin の範囲なら plugin の owner と推して再構築していました。これでは control-plane plugin の local SID の aux に plugin の owner タグが付き、`vinbero plugin aux free` や `vinbero plugin aux purge` がその SID の aux を 0 で上書きして index を解放します。また、`RecoverAuxIndices` が失敗しても空の allocator で起動していたので、entry が参照している index を別の SID に払い出すことがありました。いまは owner を推さず、`aux_owner_map` を読めないときも起動を止めます。

拒否したときのエラーは次のとおりです。

```
initialize vinbero: pinned maps in /sys/fs/bpf/vinbero are not usable by this build: rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): aux_owner_map lacks the builtin owner tag of aux indices that SID entries refer to (3 entries)
```

[pin した map の作り直し](#pin-した-map-の作り直し)の手順に従ってください。

この拒否に当たるのは、`aux_owner_map` の pin だけを手で消したときか、owner タグが読めなくなったときです。`aux_owner_map` を持たない版の pin dir は headend map の key の大きさが違うので、この確認より前に [pin の互換条件](#pin-の互換条件) で拒否されます。

pin 無効時は map が毎回空から始まるので、owner も aux を参照する entry も無い状態で起動します。

owner タグ format は `pkg/bpf/maps.go::AuxOwnerVersion` で版数管理しており、`ParseAuxOwnerTag` は legacy の unversioned format (`plugin:endpoint:32` / `builtin`) と v1 の versioned format (`plugin:v1:endpoint:32` / `builtin:v1`) の両方を受理します。

#### 独立 PluginAux は復元される (Phase 2)

Phase 1d までは `vinbero plugin aux alloc` で払い出した「独立 aux」(SID に未 bind の index) は daemon 再起動で失われていました。Phase 2 で `aux_owner_map` の pin を導入したため、`pin_maps.enabled: true` の構成では独立 aux も含めて owner と index 使用状況が再起動を跨いで保持されます。

実装詳細は `pkg/bpf/maps.go::RecoverAuxIndices` を参照。

#### PluginUnregister は aux を解放しない (PluginAuxPurge で明示解放)

`PluginUnregister` は PROG_ARRAY slot と server の registry エントリを消すだけで、**その slot が所有していた aux index の自動解放は行いません**。解放は operator が `PluginAuxPurge` で明示的に行います。purge するまでは、同じ slot に登録し直した plugin が前回の aux を引き継ぎます。サーバ側ではこの状態を検知すると `plugin slot unregistered with live aux entries` の warn ログを出します。

取り残し index を解放するには Phase 2 で導入した RPC を使います:

- `vinbero plugin aux list --map-type <mt> --slot <n> --match-slot`: 取り残し index を列挙
- `vinbero plugin aux purge --map-type <mt> --slot <n>`: 取り残し index をまとめて解放

SID が参照している index は、どちらの経路でも解放できません。`vinbero plugin aux free` は参照している SID の prefix を示して `FailedPrecondition` を返します。`vinbero plugin aux purge` はその index を残し、ほかを解放して、残した index を応答の `in_use_indices` で知らせます。その SID を削除してから、もう一度実行してください。残した index は元の slot の所有のままなので、その slot に plugin を登録し直すと、新しい plugin がその aux を読み書きでき、その slot を action に持つ SID もその aux のまま新しい plugin で動きます。

`PluginAuxPurge` は `sid_aux_map` の zero-write と allocator slot 解放、`aux_owner_map` のクリアを 1 RPC で行います。Phase 1d までは daemon 再起動まで回収されない問題がありましたが、Phase 2 ではオンライン回収が可能です。

## XDP program の attach

XDP と TC (TCX) の program は bpf_link で attach します。

- 既定 (`graceful_restart` 無効): link は pin しません。daemon の正常終了では `Close()` で外し (`pkg/vinbero/vinbero.go::Close`)、異常終了 (OOM kill / SIGKILL 等) では kernel が fd を閉じて外します。起動すると `internal.devices` と state の device に attach し直すので、停止から attach までの間、この node を通る転送は止まります
- `settings.graceful_restart.enabled`: link を `<pin_maps.path>/links/` に pin します (`xdp_<ifindex>_<mode>`、`tcx_<ifindex>`)。daemon が止まっても (crash でも) link は attach したまま残り、program は前回の process が load した map (pin した map と、前回の process の pin しない map) で転送を続けます
  - tail call の table を pin できなければ、そのロードでは link も pin しません。`graceful restart: the data plane detaches when vinberod stops` と警告し、停止時に program が外れます。
  - tail call の table (`PROG_ARRAY`) も、load ごとに `links/progs/<XDP の entry program の id>/` に pin します。kernel は `PROG_ARRAY` の最後の user reference が閉じると中身を空にするので、pin しないと、process が終わった時点で attach したままの program の tail call がすべて失敗します。xdp モードの BUM では、同じ場所に `bum_flood_map` も pin します (`pin_maps` だけでも pin します。[bum_mode.md](bum_mode.md#要件と制約))。`pin_maps` では `esi_map` と `esi_peer_map` もここに pin します (名前での pin はそのまま残ります)。次の起動が、pin された map を attach したままの program が使っているかを見分けるためです ([Ethernet Segment](#ethernet-segment))
  - 次の daemon は attach の段で、interface の ifindex と XDP の mode が同じ pin を引き継ぎます。program はまだ前回のものです。ifindex が違う pin (interface を作り直した) と mode の違う pin は外してから attach し直すので、その device だけ短く止まります
  - その device の pin が読めない (load できない) と、その device の attach は失敗します。新しい TCX の link を足すと前回の program と 2 つ並んで動き、XDP は前回の link の下に attach できないためです。引き継いだ XDP の link は前回のまま pin して残すので、前回の program が転送を続けます。pin を消すと attach し直せます
  - attach を終えた device の XDP と TCX の link は、2 つとも pin するか、どちらも pin しないかのどちらかです。片方の pin に失敗した device はもう片方の pin も外し、daemon の停止で 2 つとも外れます
  - attach と pin は TCX、XDP の順で、新しい XDP の link は TCX の link を pin できたときだけ pin します。2 つの pin の間で daemon が止まると、TCX の link だけが pin されて残ります。その interface では次の起動まで XDP が動かず、パケットは kernel が転送します。次の daemon はその TCX の link を引き継ぎ、XDP の link をすぐに attach して pin します
  - 引き継いだ TCX の link の隣に新しい XDP の link を attach するとき (上の場合と、XDP の mode を変えた場合) は、先に TCX の link の program を自分の program に差し替えます。差し替えに失敗した TCX の link は外して attach し直します
  - 起動の最後 (BGP の runtime、plugin、exporter の起動の後、RPC server の起動の前) に、引き継いだ link の program を自分の program に差し替えます (`bpf_link_update`)。差し替えは atomic で、program の無い瞬間はありません。この時点で、自分の program が読む pin しない map (`ingress_vrf_map`、policy など) は書き終わっています。pin した `esi_map` と `esi_peer_map` は前回の run の DF と member を保ち、自分の program は、最初の EVPN の End-of-RIB か restart の掃除で保持が終わるまで、それで転送します ([Ethernet Segment](#ethernet-segment))。prober の `ecmp_live_map` だけは、prober が起動したばかりで空なので、prober の判定がそろうまで (既定で interval × multiplier、300 ms) すべての path を生きているとみなします。差し替えは TC、XDP の順です。今回の XDP の program が metadata で渡すパケットを、前回の TC の program が読めない場合があるためです。差し替えに失敗した link は外して attach し直します
  - state の device を attach し直した後、どの device にも引き継がれなかった pin は外します。config から外した device、state から外れた device、attach し直せなかった device (一時的な失敗も含みます。前回の program に古い map のまま転送を続けさせないためです) の pin です。`DeviceDetach` と interface の消滅でも pin を外します
  - BUM のコピーを通す copy device (`vinbero-bum`、[fdb_vrf.md](fdb_vrf.md#bum転送)) の TCX の link も `tcx_<ifindex>` に pin し、同じように引き継ぎます。copy device は停止しても削除しません。差し替えは、どの device の link よりも先に行います。device の TC の program が、copy device の program へコピーを渡すためです。新しい process の TC の program のコピーは、差し替えが済んでから copy device へ送ります。`TakeOverPrograms` より前に TC の program が動き出す device (新しく attach した device、XDP mode を変えた device) があるときは、先に copy device の program を差し替えます。copy device の link を pin できないときは copy device を使わず、コピーを入力ポートへ戻します。使うと、crash の後に device の pin した program だけが残るためです。新しい process が copy device を使わないときも、copy device (名前と alias で探します) の以前の link は `TakeOverPrograms` まで残します。それまでは device の以前の program が copy device へ clone するためです
  - pin した tail call の table のうち、pin した XDP の link がどれも使っていない load の分 (pin した後で起動に失敗した load の分) は、次の起動が外します
  - 差し替えの後、前の世代の pin を外します。`bum_flood_map` は外す前に空にして、flood devmap と egress program の参照の輪を切ります。`graceful_restart` を無効にした起動は、link とあわせて外します
  - 差し替えるまで、前回の program の stats と FDB 学習の event は前回の map に入り、捨てられます。登録した XDP plugin は、起動の初めに今回の program の `PROG_ARRAY` にも load し直すので、差し替えの前後で plugin の slot は空になりません ([Plugin 登録](#plugin-登録))
  - daemon が戻らないと、program は前回の状態のまま動き続けます。外すには、[pin した map の作り直し](#pin-した-map-の作り直し)の手順 1〜4 に従い、一時的に起動した daemon も止めます。制御用の map は残し、次の起動前に設定を元に戻します。`links/` の pin を手で消しても外れますが、xdp モードの BUM では `links/progs/<id>/bum_flood_map` を空にしないまま消すことになり、その load の map と program が host の再起動まで残ります ([bum_mode.md](bum_mode.md#要件と制約))
  - `pin_maps.path` を変えて起動すると、前の path の link が残り、attach に失敗します。変更前に前の path で同じ手順を実行します。
- 別のプロセスが XDP を attach していると、attach は失敗します。`ip link set dev <iface> xdp off` で外してから起動します

`vinbero device attach` で実行時に attach した device は `state.json` の `devices` に記録され、次の起動で attach し直されます。interface が消えている entry は起動を止めずに捨てます。詳細は [device_attach.md](device_attach.md) を参照してください。

## controller に割り当てた XDP program の map

daemon の再起動後も XDP program の map を使い続けるには `pin_maps` を有効にします。
pin 名で slot、map、controller と map の形を識別します。
map の権限を与えた登録には manifest version 8 以上が必要です。store は登録内容に応じて、必要な version のうち最も新しいものを使います。
再起動後も宣言の逆順に entry を消せるように、`xdp-plugins/<controller>.map-order` に map の順序と quota を記録します。
書き込んだ entry は kernel の map だけに残ります。
pin しない場合は controller が入力から表を作り直します。

graceful restart の間、host は既存の key と値を保留します。
新しい key はすぐに追加し、保留した key の変更は控えておきます。
再起動の判定後に始めた replay が完了してその map の宣言が届くか、判定から 5 秒たつか、早い方で保留を解きます。
controller を差し替えても保留は引き継ぎます。
権限を取り消したときや STRICT で入力を失ったときは保留した entry も消します。
引継ぎや再起動の間は前の entry も残るため、書き込まれた件数が新しい宣言の quota を一時的に超えることがあります。
この間にもう一度再起動しても保留は続きます。quota を引き下げて収まらなくなったときは保留を解きます。
graceful restart が無効なら、map ごとに最初の宣言で直ちに entry を入れ替えます。
宣言が届かない map の entry は引継ぎの期限に消します。

pin を無効にして起動に成功すると、controller の古い map の pin を消します。
`MAP` に対応していない版に戻すときは、今の daemon が entry と pin を消せるうちに controller の登録を解除してください。
古い版では権限を復元できず、別の map で program を load します。
pin が残っていると、再び新しい版にしたときに古い値を読み込むおそれがあります。

## plugin の SR Policy candidate

SR Policy の権限を与えた登録には manifest version 5 以上、probe の宛先を許可した登録には version 6 以上が必要です。
store は登録内容に応じて、必要な version のうち最も新しいものを使います。
host は設定済みの candidate が変わるたびに保存します。 store は segment list、preference、owner の distinguisher を `<name>.srpolicy` に保存します。GR では peer 接続前に復元し、通常起動では新しい宣言を使います。
graceful restart で書き込みに失敗しても、保留が解けるか権限を取り消すまで、有効な candidate は保存したままにします。
quota を引き下げて保存した集合が収まらなくなった場合、形式が不正な場合、または scope の外にある場合、host はその集合の復元を見送り、plugin を起動します。
plugin は新しい集合を宣言できます。

graceful restart では、古い policy ID を掃除する前に、有効な candidate を SR Policy の table に戻します。
復元した key の変更は、再起動の判定後に始めた replay で完全な宣言を受け取るか、判定から 5 秒が過ぎるまで保留します。
table と保存する集合の両方に空きがあれば、新しい key はすぐに追加できます。
保存する集合の上限は plugin ごとに 1,024 件で、復元時に書き込みを待っている key も数えます。上限に達すると、新しい key は空きができるまで待ちます。
新旧の key が同時に残る間は、設定済みの件数が plugin ごとの quota を一時的に超えることがあります。
この間にもう一度再起動しても、quota が同じなら新旧の key をともに復元できます。
登録し直しても新しい scope 内の key は保留を引き継ぎます。
権限の取り消しや登録の解除では、すぐに candidate を撤去し、失敗すればエラーを返します。


## Plugin 登録

`vinbero plugin register` で登録したカスタム BPF plugin は、PROG_ARRAY (`sid_endpoint_progs`、`headend_v4_progs`、`headend_v6_progs`、`headend_l2_progs`) の slot に入ります。PROG_ARRAY は load ごとに作り直すので (次の process が引き継ぐ形では pin しません。`graceful_restart` で load ごとに pin するのは、attach したまま残る前回の program のためです)、新しい daemon の slot は空から始まります。

- 登録が成功すると、daemon は登録の内容 (map の種類、slot、プログラム名、ELF とその sha256) を state file と同じ directory の `xdp-plugins/<map の種類>-<slot>.json` に記録します (`pkg/server/plugin_record.go`)。同じ slot に登録し直すと記録も置き換わり、`plugin unregister` で消えます
- 起動のたびに、記録した ELF を同じ slot に、RPC の登録と同じ経路 (検証、定数、共有 map との結び付け) で load し直します。device の attach、cplane plugin の restore、`graceful_restart` での program の差し替えのどれよりも前です。`graceful_restart` を有効にしていない起動でも同じです
- 再起動の前と同じ program かどうかは、slot の番号と記録した sha256 で決まります。kernel が付ける program の id は変わります
- 記録が読めない、sha256 が合わない、load に失敗した (kernel の更新で verifier が拒否した、など) 場合は、log に warning を出し、その slot は空のままにします。記録は残すので次の起動でもう一度試します。要らなくなった記録は `plugin unregister` で消せます (slot が空なので `NOT_FOUND` を返しますが、記録は消えます)
- 次の起動が slot に load するのは、登録の RPC が返った時点でその slot にある program か、何も load しないかのどちらかで、slot に無い program を load することはありません。そのために、記録は 2 段階で書きます。program を slot に入れる前に、未完了の印を付けた記録を書き、入れた後で完了に書き換えます。起動時は完了した記録だけを load し直し、未完了の記録は log に error を出して、その slot を空のままにします (記録は残すので、`plugin unregister` で消せます)
- 記録を書く前に、kernel を使わずにできる検査 (要求の内容、slot の範囲、ELF の読み込み、plugin の検査、定数) を済ませます。ELF が壊れている登録は、記録に触れずに invalid argument で断ります
- 未完了の記録を書いた後で失敗した場合 (記録の fsync、program の load、slot の更新) は、slot の前の記録を書き戻します。loader が panic した場合も、slot を更新する前なら書き戻します。更新を始めた後の panic では、slot がどちらの program を持つか分からないので、未完了の記録を残します。書き戻しにも失敗した場合は未完了の記録が残り、次の起動ではその slot を空のままにします。完了への書き換えに失敗した場合は、program は slot に入ったまま RPC はエラーを返します。書き換え (rename) 自体が失敗した場合、次の起動ではその slot を空のままにします。rename の後の directory の fsync だけが失敗した場合は、完了した記録が disk に残っていれば次の起動はこの program を load し、残っていなければ slot を空のままにします。どちらも、登録の RPC が返った時点で slot にある program です
- cplane plugin が戻らなくても、記録した XDP plugin は load し直します。cplane plugin が宣言し直さない SID は未確認のままなので、その SID を使う VRF の経路は広報しません。decap の grant も書かないので、DecapVRF の SID では plugin から End.DT への受け渡しが落ちます
- plugin が持つ map のうち controller に割り当てていないもの (counter など) は、load し直すと空から始まります。独立 aux の扱いは [plugin-sdk.md](plugin-sdk.md) を参照してください

## Stats 値

- `stats_map` / `slot_stats_*` は PERCPU_ARRAY で in-memory
- daemon 再起動でリセット。`vinbero stats reset` / `stats slot reset` 相当
- 長期集計は外部 metrics 基盤 (Prometheus 等) にエクスポートして保持する設計を想定

## 一括削除 (`vinbero ... flush`)

pin 有効で運用すると「全部一旦クリアしたい」場面が出ます。次の 7 つのコマンドには `flush` サブコマンドがあり、**`--yes` フラグ必須**でエントリをまとめて削除できます (`--yes=false` は何も削除せずエラー終了)。`vrf` など、ほかのコマンドにはありません。`hl2` と `vt` 以外の flush は、BGP や plugin が書いたエントリを残します (`hl2` と `vt` のエントリには owner の記録がありません)。`--yes false --bd-id 100` のようにフラグ以外の余分な語がある場合も、何も削除せずエラー終了します:

```bash
vinbero sid flush --yes              # SID function + aux
vinbero hv4 flush --yes --all-vrfs   # L3 Headend v4 (--all-vrfs を省略すると global VRF だけ)
vinbero hv6 flush --yes --all-vrfs   # L3 Headend v6 (同上)
vinbero hl2 flush --yes              # L2 Headend
vinbero peer flush --yes --bd-id 100 # 部分フラッシュ (BD 単位)
vinbero fdb flush --yes --keep-static # 動的学習だけ消す
vinbero vt flush --yes --table-id 5  # 部分フラッシュ (table 単位)
```

Flush はサーバ側で `sid_function_map` を iterate → 1 件ずつ `Delete` + aux 解放という流れ。`pin_maps.enabled: true` の場合、削除結果は kernel map に即反映されるので、**消したエントリは pin した map からは戻りません**。ただし動的学習の FDB エントリは、Linux bridge に MAC が残っていれば、次回起動時に bridge から学習し直すことがあります。rm -rf で pin dir を吹き飛ばすより、schema を保ったまま state だけクリアしたいときに使えます。

### `BPF_F_RDONLY_PROG` への移行

control plane だけが書く map は `BPF_F_RDONLY_PROG` 付きで作ります ([plugin-sdk.md](plugin-sdk.md#kernel-が拒否する-ro-map))。この flag が無かった build が pin した map は、flags が違うので本来は引き継げません。vinberod は load の前に、pin dir の制御 map のうち 1 つでも違いがこの flag だけのものがあれば、pin されている制御 map をすべて作り直します。この build の flag で新しい map を作り、古い map の entry を写し、新しい map を古い pin の名前に rename で置き換えます (途中で止まっても、map ごとに古い pin か新しい pin のどちらかが残り、次の起動がもう一度すべてを作り直します)。作り直した map の名前は log に 1 行出ます (`recreated maps an earlier build pinned with BPF_F_RDONLY_PROG`)。[owner map の拡張](#pin-の互換条件) を試みた後も制御 map の pin に flag 以外の違いが残れば、この flag の移行は行わず、上の不一致として扱います。

flag の違う map だけでなくすべてを作り直すのは、`graceful_restart` での upgrade のためです。前回の program は持っている map で転送を続け、起動の最後に自分の program に差し替えた時点から新しい map を使います ([XDP program の attach](#xdp-program-の-attach))。前回の program は peer と owner (`bd_peer_map` と `bd_peer_owner_map`)、学習した FDB entry とそれが指す peer のように、いくつかの map を組で読みます。一部の map だけを作り直すと、この起動が書き換える map と前回のままの map が組になり、前回の program が食い違った状態で転送します。すべてを作り直せば、前回の program は前回の一揃いを、この起動は新しい一揃いを使います。前回の map を書くのは前回の program の FDB の学習だけで、差し替えまでに学習した MAC は差し替えた後にもう一度学習します (それまでは unknown unicast として flood します)。この起動で差し替えまでに書いた変更は、差し替えた時点で転送に効きます。

downgrade で flag の無い build に戻すと、古い build はこの flag 付きの pin を不一致として拒否します。[pin した map の作り直し](#pin-した-map-の作り直し)の手順に従い、最後の起動で古い build を使ってください。新しい build が pin を作り直したあと、最初の起動が verifier などで失敗した場合も同じです。

## graceful restart

`settings.graceful_restart.enabled` (`pin_maps` が必要) を有効にすると、BGP で学んだ経路の転送を再起動の間も続けます。考え方は BGP Graceful Restart (RFC 4724) の restarting speaker と同じです。BGP 側の動きは [srv6_bgp.md](srv6_bgp.md#graceful-restart) にあります。

- **data plane**: XDP / TC の link を pin できれば、停止 (crash を含む) の後も program は attach したまま、前回の map で転送を続けます。次の daemon が link を引き継ぎ、起動を終えてから自分の program に差し替えます ([XDP program の attach](#xdp-program-の-attach))。
- **停止**: auto-advertise の経路を withdraw せず、End.DT4 / DT6 の SID も消しません。EVPN auto-advertise も同じで、RT2 / RT3 と Ethernet Segment の経路を withdraw せず、End.DT2 / DT2M の SID も消しません。BGP の kernel の経路 (`ipv6_unicast`) も消しません。session は NOTIFICATION を送らずに閉じるので、相手は経路を stale として保ちます。crash (SIGKILL) でも TCP が閉じるだけなので、相手は同じように保ちます。GR を合意していない対向は切断時に経路を消すことがあります。
  通常の graceful restart で復旧した session が再び切れると、接続の衝突がなくても、helper は最初の切断から stale のままの経路を消します。
  link を pin していても、Restart Time が過ぎる前に転送が止まることがあります。
  もう一度再起動する前に、各 peer が必要な経路を受け直したか確認してください。
  対向の Vinbero で、再起動する node のアドレスを指定して `vinbero --json bgp peer get --neighbor <address>` を実行し、[stale な path がなくなってから family ごとに確認します](srv6_bgp.md#graceful-restart)。
- **起動**: `--bgp-enabled` の起動では、前回の BGP applier が書いた VPN の trigger と ECMP group、BGP の kernel の経路を消さずに残し、「前回の状態」として覚えます。前回の applier が書いた EVPN の FDB entry、bridge domain の peer、segment の ECMP group も同じように残します。`bgp.global.local_asn` を前回から変えた起動では、前回の ASN の entry は残さずに消します ([vrf.md](vrf.md#起動時の-bgp-の-entry-の削除))。auto-advertise は、前回の End.DT4 / DT6 の SID のうち、記録の VRF の名前、device、behavior が同じものを引き継ぎます。EVPN auto-advertise は、前回の End.DT2 / DT2M の SID のうち、bridge domain と bridge の device が同じものを引き継ぎます ([auto-advertise の service SID](#auto-advertise-の-service-sid))。新しく割り当てると、相手の stale の経路が指す SID が別の VRF に decap されうるためです。前回の SID の function は、locator の登録の直後に予約するので、plugin などに割り当てられることはありません。locator が無くなった SID は予約できず、引き継ぎもしませんが、掃除で消します。device の不一致で削除した SID は、その後に起動が失敗しても元には戻りません。残った SID は次の起動で処理します。
- **前回の状態の掃除**: 設定および復元した静的 neighbor (`admin_down: true` のものと動的 neighbor は対象外) から、graceful restart の family のうちその neighbor に設定したものの End-of-RIB が届くか、起動が終わってから (neighbor を足し、auto-advertise が SID を引き継いだ後から) `restart_time_sec` が過ぎると、前回の状態のうち、この起動で経路を受け直さなかったものを消します。trigger を先に、ECMP group を後に消し、どの VRF も引き継がなかった SID も消します (`auto_advertise` を無効にして再起動した場合も同じです)。受け直したのに kernel に書き込めなかった IPv6 unicast の経路は、前回の経路を消さずに残します。起動時の kernel の経路の読み込みは、ほかのプログラムが table を変えている間だと経路を取りこぼすことがあります。 アドレスを解決できない peer があると、期限まで掃除を待つことがあります。
  そのため掃除では main table の経路の一覧を取り直し、前回の BGP の経路を探します。
  この実行で受け直した経路や書き込んだ経路、書き直し待ちや撤去待ちの経路、今回の掃除ですでに削除を試みた prefix は飛ばします。
  残りの経路を消し、消す経路が見つからなくなるまで一覧を取り直します。
  一覧の取得は最大 5 回で、kernel が中断の印を付けた dump はやり直すため、1 回の取得につき最大 5 回、合計で最大 25 回 dump します。
  受け直した経路の書き込みと、掃除で消せなかった BGP の kernel の経路、VPN の trigger、ECMP group の撤去は、[書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行) でやり直します。trigger を消せないうちは、その trigger がどの group を指すか分からないので、前回の group をすべて残し、trigger を消せた後で消します。その間に別の owner (RPC など) のものになった entry には触れず、消し直す対象から外します。経路を受け直した prefix の trigger は、この起動が書き直すまで前回のものです。ただ、その prefix の新しい group が前回の group と並んで入りきらないことがあるので、前回の group を残す理由にはしません。その prefix の経路がすべて withdraw され、trigger をまだ消せないうちは、前回の group を残します。log に `graceful restart: removed the forwarding state of the earlier run` を 1 行出し、`after` が起動 (BGP の起動) からの時間です。掃除のうち EVPN の部分は [graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry) に書きます。
- **消せなかった SID**: 掃除で消せなかった前回の SID は、消せるまで残り、前回の device に decap し続けます。その device がもう別の VRF のものでも同じです。掃除の log の `service_sids_pending` がその数です。消し直すたびに `earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying` の warning を出し、`pending` に残りの数、`retry_in` に次に消し直すまでの時間を載せます。消し直しは 1 秒後から間隔を倍にし、1 分ごとまで延ばして続けます。すべて消せると `removed the earlier-run SIDs left by the sweep` を出して終わります。entry が前回のものから替わった SID は、その entry に触れずに消し直しの対象から外します。daemon を止めると消し直しも止まり、残った SID は pin した map に残るので、次の起動が扱います。
- **前回の状態があったか**: pin dir に前回の map が残っていたときだけ、相手に「転送の状態を保った」と伝えます (Capability の Restart State bit と Forwarding State bit)。host の再起動の後など、pin dir が空のときは伝えません。

作り手ごとに、`graceful_restart` で再起動を越えて残るものは次のとおりです。

| 作り手 | 残るもの | 再起動の後 |
|---|---|---|
| data plane の program (XDP / TC) | link を pin できれば、前回の program が前回の map で転送を続ける | 引き継いで、起動の最後に自分の program に差し替える |
| BGP で受けた経路 (VPNv4 / VPNv6 / IPv6 unicast) | headend の trigger と ECMP group、kernel の経路 | 受け直したものは書き直し、受け直さなかったものは掃除で消す |
| BGP で受けた経路 (EVPN) | FDB entry、bridge domain の peer、segment の ECMP group | 受け直したものは同じ場所に書き直し、peer の index も変えない。受け直さなかったものは掃除で消す ([graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry)) |
| BGP で受けた経路 (MUP / SR Policy) | MUP の downlink と uplink、SR Policy の entry | 掃除では MUP のセッションと SR Policy の転送先、参照を確認する (後述)。同じキーと owner のセッションを受け直し、その経路が同じ VRF を指して SID を解決できる場合、掃除では MUP の entry を残す。書き込み、gate の更新、元の VRF への移動に失敗した場合や、source locator がない場合も同じ。applier は引継ぎを再試行し、セッションが gate の参照を取得するまで uplink の gate も残す。セッションが withdraw されたとき、SID を解決できなくなったとき、別の VRF に移ったとき、LLGR で stale になり新しいセッションに entry を譲ったときに消す。map の一覧取得に失敗した場合は再試行のたびに一覧を取り直し、掃除の後に見つかった entry にも同じ規則を適用する |
| auto-advertise | 相手の経路 (stale)、End.DT4 / DT6 の SID | 同じ SID で、VRF table にある prefix を広告し直す。neighbor を足す前に広告し終えるのを待つので、この node の End-of-RIB より先に届く (待つのは最大 5 秒で、それを超えると End-of-RIB が先に届きうる)。table から消えた prefix は、この node の End-of-RIB で相手が消す |
| EVPN auto-advertise | 相手の経路 (stale)、End.DT2 / DT2M の SID | 起動時に有効にする bridge domain は SID を引き継ぎ、RT3 と、bridge の FDB にある MAC の RT2 を広告し直す。`state.json` から戻した Ethernet Segment も経路を広告し直す。neighbor を足す前に済ませるので、この node の End-of-RIB より先に届く。bridge から消えた MAC は、この node の End-of-RIB で相手が消す |
| operator の RPC の entry (`sid`、`hv4` / `hv6`、`peer`、`fdb` など) | pin した map の entry (`pin_maps` で残り、`graceful_restart` には関係しない) | そのまま |
| operator の BGP 広告 (`bgp advertise-*`)・MUP (`mup create`)・local SR Policy (`sr-policy`) | `state.json`、および graceful restart の family では相手の経路 (stale) | neighbor を足す前に `state.json` から再登録・再広告する。graceful restart の family の経路はこの node の End-of-RIB より前に更新され、それ以外は session 確立後に再広告される |
| cplane plugin | 登録 (cplane store。`settings.cplane_plugins.enabled` で `--bgp-enabled` のとき)、pin した map の entry | neighbor を足す前に restore し、最初の宣言を最大 5 秒待つ。[SID の復元条件](#永続化層-statejson) に合う local SID を引き継ぎ、宣言されなかった SID は保留後に消す。input policy を持たない plugin では、pin した headend のうち scope に入るものは、同期が決まった後に始まる replay で最初の完全な宣言が届くか、同期が決まってから 5 秒たつまで転送を続ける ([plugin の再起動](cplane-plugin.md#daemon-の再起動と復元した-group))。input policy が bridge domain を委譲している plugin の EVPN の FDB entry と bridge domain の peer は、掃除まで残す ([graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry)) |
| XDP plugin | 登録の記録 | 起動の初め (device の attach、cplane plugin の restore、差し替えより前) に、記録した ELF を同じ slot に load し直す。controller に割り当てて pin した map は引き継ぎ、割り当てていない map は空から始まる |

BGP の neighbor を足す前に宣言を待つ時間と、同期が決まった後に headend を残す時間は別です。
引き継がれなかったキー付き headend は、再起動の判定後に始まる replay の最初の完全な宣言が届くか、保留期限が来るまで、以前の宛先へ転送し続けることがあります。期限は判定から 5 秒です。`keep` または `remove` で `stale_seconds` がそれより長ければ、その値を使います。
graceful restart が無効なら、input policy を持たない plugin の最初の宣言で、pin した headend がすぐに消えることがあります。

対象外のもの:

- MUP の uplink は、復元した plugin が経路を受け取る前に宣言し直すと消えることがあります。
- 停止中に binding を変えた場合、前回の entry は掃除まで前の binding のまま転送します (最大 `restart_time_sec`)。
- 掃除までは、前回と今回の ECMP group が `ecmp_group_map` に同時に載ります。`settings.entries.ecmp_group.capacity` に両方の余裕が要ります。余裕が無いと、新しい group を書き込めなかった prefix は、掃除まで前回の trigger と group で転送します。掃除で前回の group を消すとすぐに新しい group を書き込みます ([書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行))。書き込むまでの間は、前回の trigger が持つ 1 本の SID で転送します。
- policy が ID を引き継いでも転送先を登録できなければ、掃除で `sr_policy_map` の entry を消します。次の例外は引き継がなかった ID に限ります。掃除の後も前回の VPN の trigger や ECMP group が残っているとき (撤去に失敗したものや、受け直した prefix の新しい trigger をまだ書き込めていないもの) は、headend の entry か ECMP の path がまだ指している entry を、指すものがなくなったと確認できるまで残し、その policy_id をほかの policy に渡しません。前回の trigger や group が減ると、次に追跡中の状態を書き直すときに参照先を調べ直します。掃除の後に受けた policy には、ほかの掃除の後と同じく新しい policy_id を割り当てるので、そうした entry は前回の起動が書いた transport のままです。ほかの entry は掃除で消します。この起動の経路が指していても、受け直さなかった policy の entry は消します。指しているものを読めなかったときは entry をすべて残し、再試行 ([書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行)) で読み直します。

### graceful restart での EVPN の entry

data plane は、remote の MAC 宛ての frame を FDB entry (`fdb_map`) で引きます。FDB entry は bridge domain の peer (`bd_peer_map`) の index を持ち、peer が SID list を持ちます。BUM frame は、その bridge domain の flood 用の peer に送ります。`graceful_restart` を有効にして `--bgp-enabled` で起動すると、これらをすべて残します。vinberod が止まっている間も、経路を受け直している間も、remote の MAC 宛ての frame と BUM frame の転送が続きます。

BGP applier が書いた entry は、次のように扱います。

- applier の owner を持つ FDB entry、bridge domain の peer、segment の ECMP group は、起動時に消しません。前回の状態として覚えます。起動時に FDB entry か peer を読めなかったときは、3 つのどれも覚えず、error を log に出します。この回の掃除は、それらを消しません。次の起動で覚え直します。
- 受け直した経路は、entry を同じ場所に書き直します。RT2 は前回の FDB entry に上書きします。peer は、End.DT2U の SID が同じ前回の peer を、同じ index のまま書き直します。その index を指す前回のほかの FDB entry は、そのまま転送を続けます。RT3 は、End.DT2M の SID が同じ前回の flood 用の peer を、同じように引き継ぎます。member が複数ある segment は、同じ ESI の前回の peer を、同じ index のまま引き継ぎます。その peer は新しい ECMP group を指すように書き直し、前回の group は掃除で消します。
- daemon が止まっている間に別の PE へ移った MAC は、その RT2 が届いたときに、新しい PE の peer を指すように書き直します。それまでは前回の PE に転送します。
- 掃除は、受け直さなかったものを FDB entry、bridge domain の peer、segment の ECMP group の順に消します。peer は、どの経路も引き継がなかったものを消します。消せなかった FDB entry が指している peer は残します。data plane が peer の背後で学習した MAC は、peer と一緒に消します。消すのは、その index を別の peer に渡す前です。この MAC を消せなかった間は、applier は空いている index に unicast 用の peer を書かず、再試行でまず MAC を消します。flood 用の peer と segment の peer は、背後で MAC を学習しないので、通常どおり書きます。graceful restart が無効でも、経路の withdraw で peer を消すときは同じです。消した数は、掃除の log の `evpn_fdb` (学習した MAC の分を含みます)、`evpn_peers`、`evpn_groups` に出ます。
- 掃除の前に、この起動の経路が引き継いだ peer は、その経路が withdraw されたり置き換わったりしても、まだ受け直していない前回の FDB entry が指している間は残します。残した peer は、経路がもう一度引き継ぐか、掃除がその FDB entry の後で消します。前回の peer を引き継いだ segment が掃除の前に解消したときは、その peer を指す前回の FDB entry を、peer と一緒に消します。
- IRB を設定した bridge domain では、MAC と IP address を持つ RT2 から vinberod が bridge device に書いた permanent の neighbour entry も、再起動をまたいで残ります。掃除は、経路を受け直さなかったものを、FDB entry より先に消します。消した数は、掃除の log の `svi_neighbors` に出ます。IRB の無い bridge にある entry は、この起動でも、BGP の session を始める前に消します。`graceful_restart` を無効にした起動と BGP を無効にした起動では、すべての VRF の bridge (state file と config の bridge) で、前回の entry を起動時に消します。BGP を有効にした起動では BGP の session を始める前です。掃除では他者が書いた `permanent` かつ `extern_learn` の neighbour も消すことがあります。`extern_learn` のない手動の permanent や FRR などが書く noarp は掃除の対象外です。ただし ARP / ND 抑制時には同じ SVI と IP の entry を選ばれた RT2 の MAC で上書きすることがあります。LLGR で stale になっていない経路を優先し、同じ条件なら後から登録されたものを選びます。消した数は log の `removed the SVI neighbours an earlier run installed for remote RT2 MAC+IP routes` に出ます。消せなかった entry は warning に出し、次の起動がもう一度消します。次の起動が graceful restart で、その bridge に IRB があれば、上の掃除が消します。
- `legacy` のローカル Ethernet Segment では、peer から EVPN の End-of-RIB が最初に届くまで (届かないときは掃除まで)、`esi_map` と `esi_peer_map` に残った前回の候補に受信した RT4 を加え、そのあと受信した RT4 から選び直して書きます ([Ethernet Segment](#ethernet-segment))。これが無いと、DF でない PE が、program の差し替えから RT4 が戻るまで、本当の DF と並んで multi-homed の CE に BUM を転送します。
- 前回の FDB entry を消した後は、EVPN auto-advertise を有効にした bridge ごとに、TC では bridge の FDB から、XDP では `fdb_map` からローカル MAC を読み直します。掃除で消したときも、掃除のやり直しで消したときも同じです。掃除の前に segment の peer とともに前回の entry を消したときと、後述する plugin の前回の entry を消したときも読み直します。peer の背後で学習した MAC を peer と一緒に消したときも読み直します。daemon が止まっている間に local の port へ移り、前回の PE が RT2 を送らなくなった MAC は、読み直した一覧にあれば local の entry として書き、広告します。XDP で消えた MAC は通信から学び直します。bridge の FDB を読めなかったときは、1、2、4、8、16 秒後に読み直します。それでも読めなければ、log に warning を残してやめます。やり直しが始まるのは、読めなかった bridge があるときだけです。やり直しでは、対象の bridge を全部読み直します。`fdb_map` へ書けなかった MAC は debug の log に出るだけで、やり直しは始まりません。
- 掃除が bridge domain の peer を消した後は、EVPN の経路を replay します。peer の index に空きが無くて書けなかった経路や segment を、このとき書きます。
- RT2 を受け直したのにまだ書き込めていない FDB entry は、書き込めるまで peer とともに残します ([書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行))。残すのは、その entry が、経路の指す peer をすでに指している場合です。経路が別の peer を指していて (MAC が移った場合)、その peer を掃除までに書き込めなかったときは、前回の entry を掃除で消します。これで前回の peer の index が空き、再試行が書き込むまで、その MAC の entry はありません。掃除で消せなかった entry も、同じ仕組みで消し直します。その間に別の owner のものになった entry には触れません。
- 以前の版が 8–31 に書いた Ethernet Segment の peer は、そこを指す FDB entry とともに起動時に消します ([BD peer の index](#bd-peer-の-index))。log に `removed earlier-layout Ethernet Segment peers in the flood range before graceful restart` を出します。

cplane plugin が書いた entry (`PluginEvpnForward`) は、次のように扱います。

- plugin の restore では、input policy がその plugin に委譲している bridge domain の FDB entry と peer を残します。ほかの bridge domain のものは消し、MUP の uplink も消します。
- 宣言は、宣言にある MAC を同じ場所に書き直します。前回の FDB entry は、この書き込みが成功した時点で、宣言が引き取ったものとして扱います。宣言した peer は、内容が同じ前回の peer の index に書くので、そこを指す前回の FDB entry はそのまま転送を続けます。SID list を変えた peer は、元の peer を指す前回の FDB entry のうち、どの宣言にも無いものがある間は、別の index に書きます。宣言から外れた peer も、そのような entry が指している間は残します。ただし、plugin がこの起動で書いた MAC は、その peer から消します。掃除までは、宣言に無い前回の entry を消しません。
- 掃除の後、plugin に入力を replay します。その replay の最初の完全な宣言で、どの宣言も引き取らなかった前回の entry を消します。replay がどうなっても、掃除の後、5 秒か T_stale (plugin の `stale_seconds`) の長いほうがたてば消します。宣言にあっても、まだ書き込めていない前回の FDB entry (新しい peer の index に空きが無い場合など) は、このとき一緒に消し、宣言の再試行で書きます。どの宣言も引き取らなかった前回の peer は、それをまだ指している plugin の FDB entry とともに消します。[復元した group](cplane-plugin.md#daemon-の再起動と復元した-group) と同じ規則です。

次の限界があります。

- plugin は、前回の entry が消えるまで、宣言した entry に加えて前回の entry も持ちます。その間は、plugin が持つ転送の entry の数が `quotas.max_headend_entries` を超える場合があります。
- entry を残せるのは、それを書いた owner だけです。daemon が止まっている間に経路が applier から plugin へ、または逆へ移った MAC は、掃除が前回の entry を消した後で、新しい owner が書きます。
- 受け直した経路が、書き込みの失敗以外の理由 (source locator が未登録など) で掃除の時点でも待っていると、前回の entry は掃除で消え、書き込めるようになったときに戻ります。
- 掃除は、`bgp.dynamic_neighbors` で受け入れた neighbor を待ちません。その neighbor の経路が掃除より後に届くと、その経路から書いた前回の entry は掃除で消え、経路が届いたときに書き直されます。
- daemon が止まっている間に local の port へ移った MAC は、前回の PE が RT2 を送り直している間は remote の entry のままです。daemon が動き続けている場合と同じです。
- EVPN の End-of-RIB を送らない相手がいると、掃除は `restart_time_sec` まで待ちます。EVPN の graceful restart を交換しない相手は、session が閉じた時点でこの node の EVPN の経路を消すので、その相手からの frame は、相手が経路を受け直すまで止まります。

plugin の local SID と、それを使う VRF の経路には、次の限界があります。

- 再起動の後の最初の宣言で aux か slot を変えた SID は、entry を消してから作り直すので、その間その SID は止まります。locator、引数長、`csid_flavor`、decap VRF の変更は [SID の復元条件](#永続化層-statejson) に従います。記録と一致しなくなった古い entry はすぐに消します ([cplane-plugin.md](cplane-plugin.md#data-plane-境界と-aux))。
- input policy を持つ plugin は、key を持つ group を宣言したかどうかによらず、scope に入る local SID を残し、宣言し直したときに引き継ぎます。広告は登録のときに消すので、SID を使う経路は replay の後の宣言で戻ります ([cplane-plugin.md](cplane-plugin.md#local-sid-と-daemon-再起動))。
- plugin の最初の宣言が 5 秒の待ちに間に合わないと、その SID を使う VRF の経路は、この node の End-of-RIB の後に BGP に入ります。相手はその間、その経路を消します。
- 記録した XDP plugin を load し直せなかった slot は空のままです。登録し直すまで、その slot に dispatch する SID と headend entry の packet は、kernel が転送するものなら落として `SLOT_EMPTY_DROP` に数え、転送しないもの (この node のアドレスあて、経路の無い宛先) は先へ進めます。tenant の VRF の headend entry のパケットは kernel へ渡し、kernel がその VRF で経路を引きます。その SID を使う VRF の経路も広報しません。登録し直せるのは RPC server の起動の後、つまり差し替えの後です。
- XDP plugin が持つ map のうち controller に割り当てていないもの (counter など) は、再起動で空から始まります。

完全に止めたいとき (相手にも経路を消させたいとき) は、`graceful_restart.enabled` と `graceful_restart.long_lived.enabled` を両方とも false にして再起動してから止めます。

## バージョンを変更する手順

一時的に起動するときも、元の起動オプションを引き継ぎます。BGP を使う場合の例は `vinberod --bgp-enabled -c vinbero.yml` です。`--bgp-enabled` を省くと BGP peer と control-plane plugin を復元しません。GR が有効でも ASN を問わず前回の BGP の entry が消えることがあります。

### 新しい版に更新する

1. 更新先の版で [pin の互換条件](#pin-の互換条件) を確認します。[pin した map の作り直し](#pin-した-map-の作り直し) が必要なら転送を止める時間を確保します。REPLACE-CSID を使う場合は [service SID の prefix の移行](#auto-advertise-の-service-sid) も確認します。
2. vinberod を停止します。状態ファイルと 2 つの plugin ディレクトリのうち、存在するものを新しいディレクトリにコピーします。以下はデフォルトのパスを使う例です。実際の設定に合わせてください。

   ```bash
   cd /var/lib/vinbero || exit 1
   mkdir before-upgrade || exit 1
   for item in state.json cplane-plugins xdp-plugins; do
       if [ -e "$item" ]; then cp -a "$item" before-upgrade/ || exit 1; fi
   done
   cd - || exit 1
   ```

3. 新しい版に入れ替え、元のオプションで起動します。GR が有効で pin に互換性があれば、差し替えまで前の program で転送を続けられます。[graceful restart の例](../../../examples/graceful-restart/README.ja.md) では `GRST_UPGRADE_FROM` に更新前の実行ファイルを指定します。
4. 起動時の警告と `vinbero sid list` を確認します。`vinbero plugin cplane stats` で復元できなかった登録がないか、`vinbero plugin aux list` で想定外の `reserved` がないかを調べます。ELF が検査を通らず XDP の slot が空なら、必要に応じて新しいヘッダでビルドし、元の `vinbero plugin register` コマンドで登録し直します。`vinbero stats show` で通信に応じてカウンタが増えることを確認します。

### 戻す版で読めるか確認する

cplane store は登録ごとに必要な manifest の version のうち最も新しいものを書きます。基本は 2、input policy は 3、native plugin は 4、SR Policy は 5、probe の宛先は 6、ホストの観測や prefix の grant は 7、controller の map は 8、公開や `plugin:` の観測は 9、`--observe map:` による map の読み取りは 10 です。旧版が知らない version の登録は復元されません。`vinbero plugin cplane stats` で確認し、必要なら旧版で使える plugin を登録し直します。

`state.json` は記録ごとに確認します。厳密に読み取る記録に未知の項目があると起動できません。`service_sids` の `bd_id`、`runtime_bgp_peers` の `passive_set`、`ebgp_multihop_set`、`add_paths_receive_set`、MUP の `route_targets_from` を確認してください。`vrf_objects` では未知の項目が次の保存時に警告なく消えることがあります。

### 旧版に戻す

1. 削除を始める前に、更新手順の 2 で保存先を変えて現在の状態もコピーし、元のオプションで現行版を起動します。現行版を動かしたまま [REPLACE-CSID の対象経路を撤回](#auto-advertise-の-service-sid) し、対向が古い経路を破棄するのを待ちます。広い prefix が消えたことを確認します。uB6 未対応の版へ戻す場合は `END_B6_ENCAPS_NEXT` と `END_B6_ENCAPS_REPLACE` の SID を削除します。`vinbero sid list` に出る prefix を `prefix` に設定し、1 件ずつ `vinbero sid delete --trigger-prefix "$prefix"` を実行します。
2. headend の `paths` に未対応の版で pin を再利用するなら、[`paths` を宣言する plugin の登録を解除](#pin-の互換条件) します。旧版が読み取れない XDP map の grant を持つ controller も登録を解除します。登録名を `name` に設定し、1 件ずつ `vinbero plugin cplane unregister --name "$name"` を実行して成功を確認します。
3. version 1 しか読めない版に戻す場合だけ、cplane store の `local-sids/state.json` を確認します。drain 中の SID があるか、引継ぎ後に `generation` または `high_generation` が 0 以外の記録が残ると、台帳は version 2 です。この場合は旧版が起動できないので、現行版で後継の SID も含めて該当する名前を削除します。必要なら所有する plugin の登録を解除します。drain が終わっていても、台帳があれば `cat /var/lib/vinbero/cplane-plugins/local-sids/state.json` で `version` が 1 か確認します。
4. 運用者が設定した SR Policy に `lists` があると、対応していない旧版は `state.json` を読めず起動しません。戻す前に 1 本だけの設定に直します。
5. vinberod を停止します。更新前のファイルを戻す場合は、現在の device や plugin の状態と合うことを先に確認します。更新後の変更は失われます。デフォルトのパスなら `cp -a /var/lib/vinbero/before-upgrade/state.json /var/lib/vinbero/state.json` で戻します。
6. [`BPF_F_RDONLY_PROG`](#bpf_f_rdonly_prog-への移行) などの違いで旧版が pin を拒否する場合は、[pin した map の作り直し](#pin-した-map-の作り直し) に従い、最後の起動で旧版を使います。それ以外は元のオプションで旧版を起動します。更新手順の 4 と同じ確認をします。

## 再起動のチェックリスト

schema が変わって pin に互換性がない場合は、[pin した map の作り直し](#pin-した-map-の作り直し)の手順に従ってください。通常の再起動は次の手順で行います。

1. **上流ルーティングで draining** (可能なら)。SID を減らす / BGP で切り離すなど
2. `vinberod` 停止
3. (必要なら) `ip link set dev <iface> xdp off` を実行。`graceful_restart` では実行しません (残した link を次の daemon が引き継ぎます)
4. 元の起動オプションで再起動 (BGP を使う例は `vinberod --bgp-enabled -c vinbero.yml`) → Ethernet Segment と L2 headend の回線の復元、Bridge/VRF reconcile、vrf_id と実行時 AC と ingress policy の復元、XDP attach (`graceful_restart` では引き継ぎ)、API で作った binding と locator の復元 が自動で走る
5. SID / Headend を再投入:
   - `pin_maps.enabled: false`: **外部コントローラから全部再投入**
   - `pin_maps.enabled: true`: RPC で入れたエントリは bpffs から復元されるので再投入不要。通常は BGP 無効時も全 VRF から前回の BGP の headend と EVPN の entry を[起動時に消します](vrf.md#起動時の-bgp-の-entry-の削除)。BGP と GR が有効なら同じ ASN の対象 entry は[掃除](#graceful-restart)まで転送を続けられます。[SR Policy の参照](#in-memory-の採番と-pin-された参照) は別に確認します。
   - L2 headend の回線、locator、Ethernet Segment、auto-advertise の service SID、および `--bgp-enabled` 時の local SR Policy・local MUP 経路・operator の BGP 広告は、どちらの場合も `state.json` から戻るので再投入は不要です
6. XDP plugin は登録の記録から load し直すので、登録し直す必要はありません。ELF を変えるときだけ `vinbero plugin register` で登録し直します。新しい版の検査に反する plugin は load されず、slot が空のままになるので、log の warning を確かめてください ([plugin-sdk.md](plugin-sdk.md#kernel-が拒否する-ro-map))。control-plane plugin も plugin store から restore しますが、native のものは、新しい daemon の native の identity が同じ間だけです。Go の version、`go.mod`、`go.sum`、control-plane SDK か native adapter の Go の source を変える build は identity を変えます (`identity.go` がそれを挙げます)。そのときは unrestored のまま残ります (log と `vinbero plugin cplane stats` に `native implementation identity changed` と出ます)。転送の状態は pin されたまま残り、委譲していた経路も built-in の applier に渡りませんが、登録したときと同じ flag で同じ名前で登録し直す (`vinbero plugin cplane register --name <plugin> ...`、[cplane-plugin.md](cplane-plugin.md#保存した登録が今の検査を通らないとき)) までは何も更新されません
7. トラフィック監視 (`vinbero stats show`, `stats slot show`) で正常性確認

## 将来拡張候補

- cplane plugin が書く MUP の uplink の graceful restart
- schema migration ツール (`vinbero admin pin-migrate` 等で capacity 変更を無停止適用)

これらは未実装です。現状は `pin_maps.enabled: true` でデータは残せますが、capacity/schema 変更時のリロードが要ります。XDP の attach は、`graceful_restart` が無効なら起動ごとに attach し直します。
