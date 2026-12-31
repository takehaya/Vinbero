# Persistence (永続化) と再起動時の挙動

このドキュメントでは、daemon (`vinberod`) を停止または再起動した後に何が残り、何が消え、何が自動で復旧するかを整理します。運用スクリプトや構成管理ツール (Ansible など) で、再起動のたびに投入し直す必要があるリソースを判断する基準になります。

## 再起動後の保持対象

`vinberod` は起動のたびに `internal.devices` を含む設定ファイル `vinbero.yml` を読み直します。ディスクに状態を保存する場所は、[状態ファイル](#永続化層-statejson) (`state.json`)、cplane store、[XDP plugin の登録先](#plugin-登録) (`xdp-plugins/`) の 3 つです。以下の表では、ホストを再起動してもこれらのファイルが残る前提で挙動を示します。なお、bpffs の pin はホストを再起動すると消えます。

中央の 2 列は daemon のみを再起動した場合の挙動です。GR は `pin_maps.enabled: true` を有効にした [graceful restart](#graceful-restart) を指します。BGP と control-plane plugin を使う場合は `--bgp-enabled` を付けて起動します。control-plane plugin を復元するには有効な store を読み取れる必要があり、復元できなかった記録はログに出力されるため起動後に確認してください。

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

API だけで組んだ L3 tenant や、EVPN auto-advertise で組んだ L2 segment は、`pin_maps.enabled: false` でも再起動後に再投入せず復旧します。L3 側の VRF device・AC・device attach・binding・locator が自動復旧します。L2 側の bridge facet・member・L2 回線・auto-advertise も同様です。`bgp advertise-*`、`mup create`、`sr-policy create` で登録した経路やポリシーも `state.json` に保存され、`--bgp-enabled` 付きで再起動すれば自動で戻ります。一方、`sid create`、`hv4`/`hv6 create`、`peer`、`vt`、`fdb create` のように data plane map へ直接登録する entry を残すには `pin_maps.enabled: true` が必要です。

既定の `pin_maps.enabled: false` は、外部コントローラを正本 (source of truth) として扱う設計です。SRv6 の制御状態は API クライアント側で保持します。`pin_maps.enabled: true` に切り替えると kernel 側に BPF map を残せるため、daemon 単体でステートフルに運用できます。

## 永続化層: `state.json`

`state.json` の保存先は `settings.state_path` で指定し、デフォルトは `/var/lib/vinbero/state.json` です。このファイルには次の制御状態を永続化します。

- Network Resource (Bridge と VRF) および実行時に attach した device
- VRF オブジェクトの `vrf_id`、実行時に追加した AC、VRF の ingress policy
- API で作成した VRF の BGP binding、L2 headend の回線、locator、Ethernet Segment
- auto-advertise の service SID (L3 VRF と EVPN bridge domain)
- operator が登録した local SR Policy、MUP 経路、BGP 広告、実行時の BGP peer・policy・IRB

control-plane plugin の module と登録内容は、別の [cplane store](cplane-plugin.md) に保存します。store が有効なときは local SID の名前と address に加え、locator 定義と dispatch 宣言も `local-sids/state.json` に保存し、`local-sids.version` で導入済みを記録します。`pin_maps` の有無にかかわらず起動時に割り当てを予約します。plugin が同じ SID を再宣言した際、pin した entry が宣言どおりであれば entry を消さずに残し、decap の grant だけを書き込みます。grant の map は pin しないためです。aux index は pin した entry から読み取り、VRF ifindex はその時点で求め直します。inventory が欠落または破損している場合は起動を拒否します。store 無効時の SID 名は memory 上にのみ保持されます。詳しくは [local SID と daemon 再起動](cplane-plugin.md#local-sid-と-daemon-再起動) を参照してください。

転送中の SID は、locator、引数長、`csid_flavor`、decap VRF のいずれかが変わると新しいアドレスへ移行します。古い SID は drain 中も転送を続けます。転送中の entry がない場合、引数長または flavor だけの変更であれば予約済みのアドレスを再利用できることがあります。pin に残った entry や保留の記録から同名の decap VRF が作り直されたと分かった場合は、SID の名前に新しいアドレスを予約します。このとき古い entry は drain せずに削除します。その他の不一致では entry を作り直します。

`srpce` の登録内容、input policy、起点、設定した intent は store に残ります。GR でも BGP-LS の replay とその後の更新から最短経路を求め直します。plugin は観測値を改めて受け取り、[公開した値](cplane-plugin.md) は再宣言が必要です。

store directory を用意できない環境では、warning を出して store なしで起動します。read-only 環境や volume なしの container などが該当します。この場合、何も復元せず、control-plane plugin の RPC は path を示すエラーとともに `failed_precondition` を返し、再起動で失われる plugin が登録されるのを防ぎます。directory に読み書きできない場合や、未 mount の volume のように参照先のない symlink を通る場合は起動を止めます。既存の plugin が失われるのを防ぐためです。

Network Resource の復元は `pkg/netresource/manager.go` の ResourceManager が担当し、起動時と稼働中に次の処理を行います。

1. 起動時に `state.json` を読み込み、記録されていた Bridge と VRF デバイスを netlink で確認します。
   - table が 253〜255 の VRF 記録がある場合は、重複 port の解決や member の変更を行わず最初に起動を止めます。詳細は [vrf.md](vrf.md#kernel-device-facet) を参照してください。
   - 2 つの device 記録が同じ port を持つ場合 (port 移動時に元の記録を更新しなかった旧版の state など) は、1 つに決めて warning を出します。現時点でその port を持つ device に残し、ほかの記録から外します。ホスト再起動後のようにどの device も持っていない場合は、その port の AC がある VRF の記録に残します。そのような AC もなければ、port を member として宣言する最後の記録 (bridge、VRF の順) に残します。宣言がなく `runtime_members` だけにある場合は最初の記録に残します。warning には残した側と外した側が出るため、意図と逆であれば正しい device に port を指定して作成または attach をやり直してください。
2. 欠けているデバイスは `ip link add` 相当の処理で再作成します。
3. 既に存在するデバイスは Create と同じ検証と収束処理で adopt します。link 種別の確認、up、不足 member の enslave、VRF table の unreachable default の設定、ifindex の更新を行います。
   - 起動時は、記録された member を[起動時の member](#起動時の-member) のとおりに戻します。作成時または attach 時に宣言した member がホストに存在しなければ起動を拒否します。稼働中の Create は要求にない member を別の master から奪わず、ホストに存在しなくても失敗しません。詳細は [vrf.md](vrf.md#kernel-device-facet) を参照してください。
   - VRF の record は unreachable default の設定 (`no_unreachable_default`) と、Vinbero が追加した経路の family (`unreachable_default_added`) を持ちます。設定のない古い record は未決定として扱い、起動時に config の値 (宣言がなければ既定値) で決定して書き戻します。
   - 作成、adopt、起動時の reconcile では、unreachable default を追加する前に、table にその経路がまだなければ保留 (`unreachable_default_pending`: VRF 名、table、family) として保存します。起動時は全 VRF の保留を経路追加の前に 1 回で保存します。VRF の record 保存前に `vinberod` が終了した場合は、次の起動で保留の family をその table の VRF record へ引き継ぎます。
   - 作成時に record を保存できなかった場合、同名の VRF device が table に残っている間はその port の lookup が経路で止まるため、保留を残します。同じ table を使い opt-out していない別の追跡中 VRF があれば、その VRF が引き取ります。後でその VRF を作成すれば自分のものとして引き取り、device が消えた後の最初の起動で VRF 削除と同じ規則により経路を外します。失敗した作成で外せなかった経路も同様に保留に残します。詳細は [vrf.md](vrf.md#kernel-device-facet) を参照してください。
   - 起動が途中で失敗した場合は、停止前にこれらの経路所有情報 (追加・削除した経路、VRF ごとの `no_unreachable_default`、保留) のみを保存します。member、`runtime_members`、重複 port を残した側、ifindex などは起動時に読んだ状態のまま残し、次の起動で決め直します。
4. 稼働中に `vinbero vrf create` や `vinbero vrf bridge-attach` で変更があれば都度 disk に flush します。VRF device と bridge はどちらも VrfService 経由で `vrf_id` を持つ一級 VRF object の facet として管理され、bridge の state record は owning VRF 名も保持します。

これにより、`sudo reboot` の後でも daemon が自動で restore するため、`vinbero vrf show` の BRIDGE / BD_ID 列に以前と同じ Bridge が表示されます。

状態の堅牢性は次の 4 点で担保します。

- 書き込みは atomic です。同一ディレクトリの temp file に書き込んで fsync してから rename し、directory も fsync するため、書き込み途中の crash や ENOSPC でも直前の `state.json` が無傷で残ります。
- 同時に届いた変更は、group commit により 1 回の書き込みにまとめて保存します。書き込み中に届いた変更は次の書き込みに相乗りします。常に state 全体を書き出すため、ある変更を含む書き込みはそれより前の変更をすべて含みます。RPC が成功を返すのは、その変更を含む書き込みの fsync が終わった後です。同じ AC の追加など何も変えない RPC も、先行する変更の書き込み完了を待ちます。AC の追加・削除 (`VrfAcAdd` / `VrfAcRemove`) と device の attach・detach は、変更後に VRF や device の lock を解放してから書き込みを待つため、pod の作成・削除が連続しても RPC が 1 回ずつ fsync 待ちで直列化することはありません。
- 保存の失敗は RPC エラーとして返します。device、bridge、VRF の RPC は kernel device とメモリ上の記録を巻き戻さず、次に成功した保存で全量を書き直して収束させます。一方、VRF の BGP binding、L2 headend の回線、locator、Ethernet Segment、VRF の ingress policy の RPC は後述のとおり状態を変えずに失敗します。
- boot 時の reconcile は fail-closed です。member NIC の消失や別種の link による名前衝突などで state の entry を実体化できない場合は、entry 名と修復手順 (デバイスの復旧または entry の削除) を示すエラーで起動を拒否します。stale な ifindex のまま続行すると FDB watcher、EVPN、SID 参照ガードが誤った index で動作するためです。parse できない `state.json` も、空 state で起動すると管理下のデバイスを黙って放棄することになるため起動を拒否します。

VRF オブジェクトは `vrf_objects` に保存します。`next_vrf_id` は次に割り当てる id、`entries` は VRF 名ごとの `vrf_id` と `runtime_acs` です。そのうち `remove_with_interface` は、interface が消えたときに自動で外す AC の印です。仕様は [vrf.md](vrf.md#ingress-facet) を参照してください。kernel device を持たない VRF もここに入ります。`config` は起動時の読み込み (config file または device / bridge の record) で作られた VRF を示し、API で作成した VRF には付きません。

```json
"vrf_objects": {
  "next_vrf_id": 3,
  "entries": [
    {"name": "tenant-a", "vrf_id": 1, "runtime_acs": [{"interface": "vb1a2b3c", "vlan": 0, "remove_with_interface": true}]},
    {"name": "tenant-b", "vrf_id": 2, "config": true}
  ]
}
```

`vrf_objects` がない state も読み込めます。その場合は起動時に id を割り当て、次の保存から記録します。削除済み VRF の id や予約済みの id 0 を別 VRF へ誤って割り当てるのを防ぐため、次の state は起動を拒否します。

- `vrf_objects` があるのに `next_vrf_id` (1 以上) または `entries` が欠けている
- `next_vrf_id` が上限の 4294967294 を超えている
- `next_vrf_id` 以上の `vrf_id` を持つ entry がある

`state.json` の消失や保存失敗などにより、pin した map に `state.json` が記録していない `vrf_id` の状態が残っている場合があります。その場合、起動時は残っている最大 id より上から採番し、記録にない id の headend entry を削除します。処理順や interface 消失時の AC の扱いについては、[vrf.md](vrf.md#永続化と-boot) を参照してください。

`state.json` の最上位で既知の項目が重複すると、`vinberod` は読み込みのたびに、重複した項目ごとに 1 回だけ警告を出します。
警告には項目名が出ますが、次の保存でファイルに残るのは読み込み後の状態だけです。
Go の JSON decoder はファイルに現れる順に項目を処理します。

- 配列は後の配列の長さに合わせ、同じ位置の要素を更新します。
  `vrfs`、`bridges`、`irbs`、`devices`、`unreachable_default_pending` では、後の要素で省いた field に、前の配列の同じ位置にあった値が残ります。
  たとえば `vrfs` で新しい `name` だけを指定すると、前の VRF の `table_id` と `members` を引き継ぎます。
  `runtime_*` の配列と `service_sids` では、同じ位置の記録を丸ごと置き換えます。
- `sr_policy_ids` では key ごとに最後の値が残ります。
  `vrf_objects`、`runtime_bgp_routes`、`runtime_vrf_policy` では、後の object が前の object を丸ごと置き換えます。
- 後から同じ項目に `null` を指定すると、その項目全体が空になります。

`state.json` のフォーマットは内部実装扱いのため、手編集は推奨しません。上記の修復手順や bridge record の owning VRF 付け替えといった例外を除き、`vinbero` CLI 経由で操作してください。

### 起動時の member

host を再起動した後は、どの port にも master がありません。
起動時に、記録された member をすべて元の bridge または VRF device に戻します。
ただし、state file は member を名前だけで記録するため、別の tenant 用に作り直した port が記録と同じ名前になることがあります。
そのため次の場合、vinberod は port をそのままにして記録から外し、warning を 1 回出します。

- **port に別の master がある場合。** warning にその master を示します。
- **port に master がなく、port のフレームを分類する AC が別の VRF にある場合。** warning にその VRF を示します。対象は、port の名前と altname に付けた untagged の AC です。VLAN device では、親の interface に付けた同じ VLAN の AC も対象です。`eth0.100.200` のように VLAN device を重ねた場合は、`eth0.100` に付けた VLAN 200 の AC と、`eth0` に付けた VLAN 100 の AC が対象です。XDP は外側の tag を読むため、`eth0` に付けた VLAN 200 の AC は対象になりません。記録どおりの VRF に AC があっても、別の VRF に 1 つでもあれば戻しません。

次の場合は、AC が別の VRF にあるとはみなしません。

- AC の VRF と、記録された device の VRF が同じ routing table を使う。
- 一方が IRB を持つ bridge の L3 VRF で、もう一方がその bridge の所有者である。
- port を記録している bridge が、AC の VRF の member である。手作業 (`ip link set master`) で入れた bridge は、入っているあいだだけ member とみなします。host を再起動すると外れるため、その後は対象になりません。
- bridge の記録が以前の版のもので、所有者が分からない。

config は起動のたびに適用します。
config が宣言する member は、別の master があっても config の device に入れ、ほかの device の記録からは warning を出して外します。

#### 作成や attach のやり直し

記録のある device に対する `VrfCreate` と `VrfBridgeAttach` も、記録された member を同じ規則で戻し、外すときは同じ warning を出します。
判断には、その時点で有効な AC を使います。起動後にコマンドで変更した AC も反映します。

- 規則により外した port があっても、呼び出しは失敗しません。応答の `dropped_members` にその port を示し、`vinbero vrf create` と `vinbero vrf bridge-attach` も表示します。
- 要求が名指しした port は、AC や master にかかわらず device に入れます。
- 記録された port を config がその device の member として宣言していれば、AC にかかわらず device に入れます。ただし、別の master から取り戻すのは起動時だけです。
- `VrfBridgeAttach` は bridge の所有者を指定するため、所有者が分からない bridge についての例外は当てはまりません。

#### 外した member を戻す

warning には、port を記録どおりの device に戻すコマンド (`join`) と、起動のたびに戻すための config の項目 (`in_config`) を示します。
起動後は、起動時の config と設定が違っていても、現在の VRF が unreachable default を使わない場合に `vrf create` コマンドに `--no-unreachable-default` が付きます。
外した member は、戻さないかぎり、次に host を再起動した後も外れたままです。
`vinbero vrf show` は外した member を表示します (`VrfShow` の `dropped_members`)。コマンドか config で port をいずれかの device に入れるか、`vinbero vrf bridge-member-remove` でその bridge から外すか、vinberod を次に起動するまで表示します。この一覧は保存しないため、次の起動の後は、外したときの log にしか残りません。
起動中に `bridge-member-remove` で一覧から最後の member を外し、変更の保存に失敗した場合、vinberod は起動完了時にもう一度保存します。
手作業 (`ip link set master`) で戻した port は記録されず、次に host を再起動した後は外れたままです。記録されている port は、`vinbero --json vrf show` の `members` で確認できます。

AC が別の VRF にあるあいだは、コマンドで戻しても次の host の再起動までしか続きません。再起動後も戻すには、次のいずれかを行ってください。

- AC を記録どおりの device の VRF に移してから (config が宣言する AC は config で移します)、コマンドを実行する。
- config で、port を記録どおりの device の member として宣言する。port に別の master がある場合も、起動のたびに取り戻します。
- AC の VRF でその bridge を使う場合は、config か `vinbero vrf create` で bridge をその VRF の device の member として宣言し、コマンドも実行する。

#### 名前だけで戻す port

master のない port は、記録と食い違うものがなければ名前だけで戻します。次の port も対象です。

- AC がない port
- trunk のように、tagged の AC だけを持つ port (どの VRF の AC でも)
- `global` の AC を持つ port
- L2 headend の circuit だけを持つ port (別の bridge domain の circuit でも)

記録された member の名前を別の tenant の port に使う場合は、vinberod の起動前に、新しい port に master か untagged の AC を設定してください。

#### 完了しなかった起動

外した member は、ほかの device がその port を記録していなければ、起動が完了するまで state file に残します。起動が途中で失敗しても、この member の記録は失われず、次の起動で決め直します。
起動の完了前に vinberod が強制終了され、続いて host が再起動した場合は、別の master があった port も次の起動時には master がありません。このとき、AC が別の VRF になければ、記録どおりの device に戻します。

`runtime_members` にある port がホストに存在しない場合は、記録から外します。

### VRF の BGP binding

`vinbero vrf-bgp bind`、`vrf-bgp update`、`vrf-bgp rt add` / `rt remove`、`vrf-bgp family add` / `family remove` (CNI の ADD が作る binding を含む) で作成または変更した binding は `runtime_vrf_bindings` に保存します。L3 (vpnv4 / vpnv6 / mup_ipv4 / mup_ipv6) と L2 (evpn) を区別せず binding 全体を保存し、`vrf-bgp unbind` で削除します。config の `bgp.vrf_bindings` は保存しません。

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

保存するのはメモリ上の binding そのものです。`families` の RT は登録順で保持し、方向は `import`、`export`、`both` のいずれかです。`import_rts` と `export_rts` は `families` から導かれますが、順序まで再現するためそのまま保存します。RT を持たない family も残します。復元時に正規化し直さないため、`vinbero vrf-bgp list` の出力は再起動の前後で変わりません。

以前の版がドット区切りの AS 番号など別形式で保存した RD や RT は、復元時に [10 進の形](srv6_bgp.md#rd-と-rt-の書き方) にそろえます。現行版で受け付けない書き方の RT (`65000:01` など) は保存されたまま戻します。起動は止めませんが、どの経路にも一致しません。`max_prefixes`、`mup_gtp4_source_prefix`、`endpoint_behavior`、`evpn_rt5` も設定されていれば保存します。`endpoint_behavior` が 0 でも 0x8000〜0xFFFE でもない記録は、破損した記録と同様に起動を止めます。

daemon 起動時の扱いは次のとおりです。

- config が同じ VRF を `bgp.vrf_bindings` で bind している場合は config を優先し、保存済み binding を `state.json` から削除して warning を 1 行出します。後で config から削除しても保存していた binding は戻りません。
- config が bind している VRF へ API で加えた変更 (bind し直し、RT や family の追加・削除、unbind) はメモリと data plane に反映されますが保存されません。次の起動で config の binding に戻ります。
- 復元は BGP の有効・無効にかかわらず、BGP session の起動、経路受信、auto-advertise、plugin の復元より前に完了します。最初に受信した経路から復元済みの binding で import 先を判定できます。
- binding が参照する VRF は、config から宣言が消えても同じ `vrf_id` のまま残ります。
- `default_locator` で参照する API 登録 locator も binding の後、auto-advertise 開始前に復元されるため ([locator](#locator))、保存済み binding はそのまま auto-advertise を開始します。
- 今回の起動に存在しない family (`bgp.global.opaque_families` から消えた opaque family や、`has_rd` を外した opaque family) を含む binding は、その family ごと復元し warning を 1 つ出します。該当 family は効かず import の索引にも入りませんが `state.json` に残り、`vinbero vrf-bgp list` に理由付きで `pending` と表示されます。該当 family が揃った最初の起動から有効になります。
  - すべての family が pending の場合、起動時 warning は binding ごとに 1 つです。service SID の予約・登録も経路の redistribute・import も行いませんが、RD 重複検査の対象には含まれます。使える family を追加するか、次回起動で family が戻ると有効になります。
  - ほかの有効な family は通常どおり動作し、family を持たない binding の扱いも変わりません。pending の family は `vrf-bgp family remove` で削除できます。`vrf-bgp update` は binding の family 全体を送り直すため、pending の family が残っている間は拒否されます。先に該当 family を削除してください。
- 保存済み binding に以前の opaque family `ls` がある場合、`vinbero vrf-bgp list` は `ls` を `pending` と表示します。BGP-LS は VRF に bind できません。opaque family を継続利用するには、別名で設定したうえで binding から `ls` を削除し、新しい名前で family と route target を登録してください。
- `endpoint_behavior` に plugin の codepoint を持つ binding は、plugin が SID を再宣言するまで経路を広報しません。詳細は [srv6_bgp.md](srv6_bgp.md#広報と取り消し) を参照してください。plugin の復元は binding の復元の後、BGP neighbor の追加前に行います。
- 保存済み binding で auto-advertise を有効にできない場合 (参照する locator が config との競合で消えた、locator 未保存の旧版 state から起動したなど) は、warning を出して起動を続けます。binding は残り auto-advertise だけが止まります。locator を登録した後に同じ内容で `vinbero vrf-bgp bind` を実行すると広告が始まります。config の binding では、VPN 経路 (`redistribute`) の auto-advertise を有効にできなければ起動を止めます。EVPN auto-advertise は config・保存済みいずれの binding でも warning を出して起動を続けます。詳細は [vrf.md](vrf.md) を参照してください。

binding の RPC は、`state.json` への書き込みが成功した場合だけ成功を返します。書き込みに失敗した場合、メモリ・data plane・`state.json` は直前の状態のまま維持され、state file の書き込み失敗エラーが返ります。`vrf-bgp bind` と `unbind` では VRF ごとの `errors` に入り、それ以外の RPC では `internal` エラーになります。同じ RPC を再実行すればやり直せます。

- bind では、`state.json` へ書き込んでから経路 import と EVPN 広告に使い始めます。VPN 経路の auto-advertise は書き込み前に新しい binding で有効にし、書き込みに失敗すれば前の binding に戻します。失敗した bind で新しく作った VRF は、ほかに参照がなければ削除します。
- unbind では、`state.json` から削除してから解除します。いずれも失敗を返した変更が再起動で現れることはありません。書き込み完了後、RPC の応答前に `vinberod` が停止した場合は、書き込んだ内容で再起動します。
- 例外として、`state.json` へ書き込んだ後に EVPN の SID を確保できず、さらに `state.json` を戻す書き込みも失敗した場合は、ファイルに新しい binding が残り、その旨がエラーに出ます。次に binding を変更して保存に成功した時点で整合します。
- `state.json` の rename 完了後に directory の fsync だけが失敗した場合は、RPC がエラーを返してもファイルが新しい内容になっていることがあります。次回 `state.json` を書き込む際にメモリの内容と一致します。

互換性の条件は次のとおりです。

- `runtime_vrf_bindings` がない `state.json` は、保存済み binding なしとして読み込みます。
- この版が知らない field を含む binding record がある場合、新しい版が書いた import 制限を無視して別 tenant の経路を取り込む危険があるため起動を拒否します。該当 field を消すか、書き出した版で起動してください。
- `runtime_vrf_bindings` を知らない旧版の `vinberod` はこの field を読まずに起動し、次の保存で消去します。旧版へ戻す前に `state.json` を控え、binding は config で宣言するか起動後に bind し直してください。
- 65535 を超える AS 番号を 10 進で読めない旧版は、現行版が保存した `70000:100` を `65535:100` として広報します。ドット区切りの `1.4464:100` で作成した binding も次回保存で 10 進に変わります。その旧版へ戻す際は、控えておいた `state.json` を使うかドット区切り形式で bind し直してください。

### L2 headend の回線

`vinbero hl2 create` (`HeadendL2Create`、CNI を含む) で作成した回線は `runtime_l2_circuits` に保存します。`hl2 delete`、`hl2 flush`、および interface の削除 (link watcher が回線ごと削除) でここから消去します。

`headend_l2_map`、`dx2v_map`、`esi_map` の各 entry は API で最後に書き込んだ側が所有します。CNI が扱うのは自身が作成した host veth の VLAN 0 の回線だけです。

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

回線は `headend_l2_map` と同じく ifindex と VLAN で識別します。`interface` と `mac` には、作成時点 (または daemon が検知した rename 後) の名前と hardware address を記録します。起動時は、保存した ifindex の interface が現在も同じ名前と hardware address を持つ場合だけ回線を復元し、推測による復元は行いません。

- interface が消えている、同名の interface が別の ifindex で作り直されている、または同じ ifindex を別の名前・MAC の interface が使っている場合: 回線を復元せず記録を削除し、warning を出します。新しい interface が古い回線を引き継がないよう、pin した map にその key の entry が残っていれば併せて削除します。回線が必要ならその interface で作り直してください。
- すべて一致する場合: entry と ESI を書き直します。pin した map では entry が残っていても ESI (`headend_l2_ext_map`) は消えているため、ここで ESI が復元されます。

稼働中の rename と hardware address の変更は link watcher が記録へ反映します。daemon の停止中に rename された回線は復元されません。

復元は state の読み込み直後、VRF table の reconcile と XDP attach の前に実行します。table を閉じるかの判定は `headend_l2_map` を参照するため、pin の有無にかかわらず保存済み回線がある table は開いたまま保たれます。背景は [vrf.md](vrf.md#encap-の外側の経路) を参照してください。

RPC は、`headend_l2_map` と `state.json` の両方を書けた場合だけ成功を返します。

- 作成: map へ書いてから保存します。保存に失敗したら map を作成前の状態 (上書き時は元の回線) に戻し、エラーを返します。
- 削除: 回線記録に削除中の印 (`deleting`) を付けて保存し、map から消したうえで記録を削除して再保存します。最初の保存に失敗したら何も変えずにエラーを返します。map の削除または最後の保存に失敗すると削除中の印が残ったままエラーになりますが、同じ削除の再実行または次回起動で削除が完了します。起動時は削除中の回線を復元せず、pin した map の entry も削除します。
- `hl2 flush`: 全回線に削除中の印を付けてから map を空にし、記録を消します。失敗時の扱いは削除と同じです。
- interface 名を解決できなくても、その名前と VLAN の記録が残っており (link watcher が消す前など) 記録の ifindex が空いていれば削除は成功します。別の interface がその ifindex を使っている場合や、記録も entry もない場合は `not_found` を返します。

binding と同じく、`state.json` の rename 完了後に directory の fsync だけが失敗した場合は、エラーを返してもファイルが新しい内容になっていることがあります。次回 `state.json` を書き込む際にメモリの内容と一致します。

作成時の map 書き込みと保存の間で daemon が強制終了すると、pin した map に記録のない entry が残りますが、RPC は成功を返していません。記録のない entry (この field を知らない旧版が pin した map に残したものなど) は取り込まずそのまま残します。作り直すと記録されます。

- `runtime_l2_circuits` がない `state.json` は、保存済み回線なしとして読み込みます。
- この版が知らない field を持つ記録、同じ ifindex と VLAN の重複記録、mode や ESI を解釈できない記録がある `state.json` は起動を拒否します。
- この field を知らない旧版の `vinberod` は読まずに起動し、次の保存で消去します。旧版へ戻す前に `state.json` を控え、回線は作り直してください。

### locator

`vinbero locator create` (`LocatorCreate`) で登録した locator は `runtime_locators` に登録順で保存します。`locator delete` (`--force` を含む) でここから削除します。config の `bgp.locators` は保存しません。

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

`prefix` は host bit を落とした形式で、`behavior` は `classic`、`usid`、`replace_csid` のいずれかです。

daemon 起動時の扱いは次のとおりです。

- 復元は BGP の有無にかかわらず登録順に行います。実行位置は cplane plugin の SID 予約復元と config locator 登録の後、BGP の applier・exporter・plugin・session・RPC server の起動前です。予約の後であるため、plugin が持つ function は locator 復元時点でそのまま使用中になります。また、保存済み binding の復元後かつ設定 binding の適用・広告前であるため、auto-advertise の SID、受信経路の encap source (`bgp.global.source_locator`)、plugin の locator 参照は最初から復元済みの locator を使えます。
- config が同名の locator を `bgp.locators` で宣言している場合や、同じ prefix の locator を持つ場合は config を優先します。保存済み locator は `state.json` から削除し、warning を 1 行出します。後で config から削除しても保存していた locator は戻りません。
- IPv4-mapped (`::ffff:0:0/96` 内) の SID を生成しうる locator は登録できません。以前の版が保存したものは warning を 1 行出して破棄し、`state.json` から削除します。prefix が unspecified と loopback (`::/127`)、link-local (`fe80::/10`)、multicast (`ff00::/8`) のいずれかを含む locator は、起動時も API でも warning を 1 行出して登録します。一部の SID がこれらの特殊アドレスになり得るため、peer はそこへ経路を引かず、該当 SID を載せた VPN・MUP・EVPN 経路は拒否されます。
- config が宣言する名前の locator を API で作成 (BGP 無効起動時など) または削除しても、メモリに反映するだけで保存しません。その名前は BGP の有無にかかわらず config の所有です。
- binding の auto-advertise が作る End.DT4 / DT6 と EVPN の End.DT2U / DT2M は、`state.json` の `service_sids` に記録された前回の SID を優先して再利用します。詳細は [auto-advertise の service SID](#auto-advertise-の-service-sid) を参照してください。新規の VRF や bridge domain へ割り当てる前に既存分の function を予約するため、起動順や追加 VRF で既存の SID 値がずれることはありません。`default_locator` がなく bridge domain の symmetric IRB だけが使う L3 VRF は、元の locator が登録されている間はその locator を使い続け、なければ記録済み SID を持つ locator を使います。記録もなければ VRF 名順で最初の bridge domain の `default_locator` を使います。
- locator の function から作られる address に entry、hold、予約のいずれかがあれば、別の割り当てには使えません。allocator は `sid_function_map` の key index を参照するため、SID 作成時・locator 追加後・再起動後で判定は一貫しています。同一 address に異なる prefix 長の entry がある場合、削除順によらず最後の entry が消えるまで使用中であり、plugin や exporter の掃除でも同じです。entry がない SID を削除しても、別処理が書き込みに先立って取った予約は残ります。hold からの取り戻しには identity と範囲の検査が必要です。
- 前回の auto-advertise や EVPN exporter が作成した SID のうち、今回の起動が引き継がなかったものは、`graceful_restart: true` では graceful restart の掃除で、`graceful_restart: false` では起動時に削除します。停止中に locator の削除や prefix・構成変更が行われ、登録済みのどの locator にも属さなくなった SID (function を持たない SID) も同様に削除します。BGP 無効起動では config の locator を登録しないため、こうした SID は消さずに残します。`graceful_restart: true` でも、End.DT2U / DT2M のうち参照先の bridge device を bridge domain がすでに持っていないものは起動時に削除します。詳細は [auto-advertise の service SID](#auto-advertise-の-service-sid) を参照してください。削除できなかった SID の function は使用中のまま残し、`graceful_restart: false` でも [graceful restart の掃除](#graceful-restart) と同様に消せるまで再試行します。このとき warning として `earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying` を出力します。
- 自動割り当てでは、空いている function を auto 範囲の先頭から順に巡回して払い出します。function を解放してもカーソル位置は戻らず、その周回中に解放された function は `function_auto_end` を越えて先頭へ戻るまでスキップします。さらに、その locator で直近に解放された 4096 個に含まれる function は次の周回でもスキップするため、先頭へ戻る直前に解放した function が即座に再利用されることはありません。`function_auto_end` までに空きがなければ先頭へ戻り、空きがすべて直近 4096 個に含まれる場合だけは最も古い解放分から払い出します。function を明示した割り当ては解放済み function をすぐに取得できます。カーソル位置と解放履歴は永続化しないため、再起動後は範囲の先頭から始まり、再起動前に解放した function はスキップしません。再起動をまたいで保護されるのは、map に entry が残る SID です。
- 起動時と `locator create` 時には、既存の canonical な SID の function を使用中に戻します。pin に残った有効な保留は [`sid_hold_time_sec`](configuration.md#settingssid_hold_time_sec) の全期間を取り直し、設定が 0 であれば解除します。消えた保留は再登録できません。
- auto-advertise の SID を削除できなかった場合は、EVPN の SID と同じくその function を解放せず使用中に保ちます。
- 同じ prefix の action を変更しても function は使用中のままです。入れ子の locator が同じ address を作れる場合、一方を強制削除しても、残った locator からその address を再割り当てすることはできません。

locator の作成時は SID 一覧を確認し、名前と prefix を予約してから `state.json` に保存します。保存中は manager の lock を解放するため、別の locator からの割り当てを妨げません。保存後に locator を公開し、source locator 登録に伴う経路の書き直しを開始します。削除時は使用中かを確認し、その locator からの割り当てを止めてから保存します。一覧取得や rename 前の書き込みに失敗した場合は変更を取り消します。rename 後に directory の fsync だけが失敗した場合は、ファイルとメモリの両方に変更を残します。crash 後の復元を保証できないため warning を出し、次回の保存で書き直します。

- `runtime_locators` がない `state.json` は、保存済み locator なしとして読み込みます。
- この版が知らない field を持つ記録、空の名前、解釈できない prefix や behavior、bit 長の不整合、名前や prefix の重複がある `state.json` は起動を拒否します。cplane plugin の SID 予約と layout が合わない記録も、API 作成時と同様に起動を拒否します。
- この field を知らない旧版の `vinberod` は読まずに起動し、次の保存で消去します。旧版へ戻す前に `state.json` を控え、locator は config で宣言するか再登録してください。

### Ethernet Segment

`auto_esi_routes` は有効な場合だけ保存します。この項目を読めない旧版に戻す前に無効にしてください。
この設定が保存されていると、BGP または `bgp.global.evpn_auto_advertise` が無効な場合に vinberod は起動を拒否します。
復旧には、`--bgp-enabled` と `bgp.global.evpn_auto_advertise: true` を指定して vinberod を起動します。
該当する segment ごとに、保存した設定に `--auto-esi-routes=false` を指定して `vinbero es create` を再実行します。
RFC 方式で DF を選出している場合は、広告を止める前に `--df-election legacy` も指定します。
`vinbero es list` で設定を確認してから、自動広告または BGP を無効にします。
既存の記録でも新規作成時でも、`df_link_tracking` の既定値は `auto` で、この場合は項目を保存しません。
`on` と `off` を指定すると項目を保存するため、この項目を読める版が必要です。
旧版に戻す前に、保存した設定に `--df-link-tracking auto` を指定して再作成し、この項目を取り除いてください。
Ethernet A-D を自動広告する segment には `off` を指定できません。

回線の稼働状態や過去の所属は保存しません。
起動時に exporter は segment より先に回線を読み込むため、追跡対象の bridge 回線がすべて停止していれば RT4 を広告しません。
`auto` では、最後の device が消えると回線の記録も消えて RT4 の広告が再開することがあります。
稼働中の bridge 回線を必須にするには `on` を指定してください。
graceful restart では経路を取り下げません。
停止中に回線が切れると、再起動するか保持期限が切れるまでほかの PE に古い RT4 が残ることがあります。
通常の起動では、最初の End-of-RIB までに segment、回線、binding、学習済みの local MAC から自動広告する経路を組み立て直します。
graceful restart では pin 済みの service SID のうち引き継げるものを使います。自動広告する経路自体は保存しません。

`vinbero es create` (`EsCreate`) で作成した Ethernet Segment は `runtime_ethernet_segments` に ESI 順で保存します。`es df-set` と `es df-clear` は記録上の DF を更新し、`es delete` は記録を削除します。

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

`rfc7432` 方式を選んだ segment では `df_election` を、ID を指定した回線では `df_id` を `state.json` に保存します。旧版はこの 2 項目を読めないため、旧版へ戻す前に方式を `legacy` に戻して ID 指定を解除してください。自 PE が接続する `rfc7432` の segment がある場合、起動時にも BGP、EVPN auto-advertise、RD が必要です。復元した回線の ID が不正であれば警告を出し、その BD では非 DF として扱います。前回の entry を再利用できる場合、最初の EVPN End-of-RIB か再起動時の掃除、あるいは運用者による差し替えまで前回の N と順位を保ちます。その間に表示する origin は、再受信済み分と自 PE のアドレスです。保持中に回線の停止で RT4 を取り下げると、前回の順位を消します。保持が終了し、かつ RT4 の再広告から DF の待ち時間が経過するまで、自 PE は非 DF のままです。前回の entry を再利用できない場合も、RT4 を広告してから待ち時間が経過するまで非 DF として扱います。vinberod は起動時に設定ファイルから `bgp.global.evpn_df_wait` (既定値 `3s`) を読みます。待ち時間は `state.json` に保存しません。

`legacy` 方式の `df_pe_src_addr` には、operator が `es create`、`df-set`、`df-clear` で指定した DF を保存します。BGP の DF 選出が決めた DF は保存しません。起動時は記録した DF を `esi_map` に書き込み、他の PE から RT4 を受信するまでその DF を維持します。後述の graceful restart で前回の DF を保持する場合、記録済み DF が効くのは保持終了後に他 PE の RT4 を一度も受けていないときだけです。ただし前回の run ですでにその DF が効いていた場合は例外です。例外として、EVPN auto-advertise が有効で `rd` を持つ segment では、ESI が検証を通る限り起動時に BGP の DF 選出が DF を決めます。仕様は [srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) を参照してください。`rd` は RT4 の auto-advertise に使う値であり、`esi_map` には保存されないため `state.json` にだけ残ります。

Ethernet Segment は `pin_maps` の有無にかかわらず `state.json` から復元します。`pin_maps.enabled: true` では `esi_map` と `esi_peer_map` も pin しますが、`pkg/bpf/bpf.go` の `pinnedRebuiltMaps` として起動ごとに組み立て直す対象です。中身を引き継がない起動ではロード前に 2 つの pin を削除します。そのため新しい map は空から始まり、前回の run が attach したまま残した program は旧 map を使い続けます。復元処理は `state.json` から `esi_map` を書き込んで未記録 entry を消し、`esi_peer_map` は BGP applier が受信した RT4 から書き込みます。

復元時のルールは次のとおりです。

- 復元は state 読み込みの直後、L2 headend 回線の復元より前に実行します。VRF table の reconcile、EVPN の掃除、XDP attach、BGP より前であるため、ESI を持つ回線の最初のフレームから split horizon と DF 判定が効き、BGP の DF 選出も最初の RT4 から local attach を認識できます。
- Ethernet Segment の記録は interface を持たないため、照合せずそのまま復元します。ESI を持つ回線は回線側の照合規則 (ifindex、名前、MAC の一致) で復元可否が決まるため、interface が消えて回線が戻らなくても Ethernet Segment は残ります。稼働中に interface を削除した場合も同じです。
- `legacy` かつ BGP 有効の起動では、graceful restart で保持している場合を除き、peer 追加前に local attach の Ethernet Segment の DF を選び直します。RD がある場合は `es create` と同じ [RT4 の広告条件](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) を適用します。
- `state.json` の Ethernet Segment や L2 headend 回線の ESI が規定の形式 ([srv6_bgp.md](srv6_bgp.md) の ESI type 別レイアウト) を満たさなくても起動は止めません。data plane へ復元したうえで ESI を含む警告を出力し、起動時の DF 選出と RT4 広告は行いません。他 PE の RT4 受信時の DF 選出は通常どおり動作します。type 6 以上の ESI を GoBGP の受信側が通すためです。該当の記録は `vinbero es delete` (回線は `hl2 delete`) で削除し、正しい ESI で作り直してください。

`legacy` 方式で `pin_maps.enabled: true` と BGP および `graceful_restart` を有効にした場合、前回の run が attach したまま残した program が `esi_map` と `esi_peer_map` を使っているとき (`links/progs/` の下にも pin されます。[XDP program の attach](#xdp-program-の-attach) を参照) は、次の規則で中身を保持します。

- 記録と DF 以外が一致する local attach segment は `esi_map` の DF を保ち、`esi_peer_map` も前回の run が書いた member を残します。保持は、いずれかの peer から最初の EVPN End-of-RIB が届くか、restart の掃除 (`restart_time_sec`) まで続きます。
- 保持期間中の選出では、自 PE と受信済み RT4 に加え、前回の run が残した member と DF (operator が記録した DF でないもの) も候補に含め、前回 member を `esi_peer_map` に残します。未着の RT4 のせいで自 PE が本来より低い PE の代わりに DF になるのを防ぎ、split horizon も維持します。受信した RT4 の member は追加し、今回の run で受信後に取り下げられた候補は両方から外します。
- 前回の DF が operator 記録の DF であれば、通常の起動と同じく他 PE の RT4 が届くまでそれを保ちます。それ以外の記録済み DF は保持期間中には効きません。
- 保持が終わると、どの RT4 も戻さなかった member を削除し、受信済み RT4 から DF を選び直します。掃除ログには保持中だった segment 数が `evpn_segments_held` として出力されます。segment に対して `es create`、`es delete`、`es df-set`、`es df-clear` のいずれかを実行すると、その segment の保持は即座に終了します。
- 起動時に `esi_peer_map` を一覧取得できない場合は何も保持せず通常どおり DF を選び、本来保持が終わる時点で map を一覧し直します。
- 保持期間には 2 つの制約があります。第 1 に、自 PE の停止中に segment を離れた候補は RT4 を送らないまま候補に残るため、それが最小アドレスだった場合は保持が終わるまで BUM を転送する PE が不在になります。第 2 に、全 RT4 を運ばない peer (route reflector なし構成の各 PE や EVPN 経路を持たない peer) の End-of-RIB でも保持が終了します。DF である PE の RT4 より先に届くと一時的に重複転送が起き得ますが、全 peer を待つと DF 消失時に `restart_time_sec` まで無転送になるためこの設計としています。
- graceful restart なし、BGP 無効、または前回の load がこの map を pin していない downgrade 後の起動では、`state.json` の DF を戻して member を学習し直します。
- 保持対象の map は前回の program がそのまま転送に使っているため、起動が途中で失敗した場合でも、前回の program は復元済みの `esi_map` と BGP applier が書き込んだ `esi_peer_map` で転送を続け、次の起動で両方を戻し直します。

Ethernet Segment の RPC は、`esi_map` と `state.json` の両方を書けた場合だけ成功を返します。

- 作成 (上書きを含む): map へ書いてから保存します。保存に失敗したら map を作成前に戻し、ESI ごとのエラーを返します。DF の選び直しと RT4 広告は保存成功後に行います。
- 削除: map から消してから保存します。保存に失敗したら entry を書き戻してエラーを返します。RT4 の取り下げは保存成功後に行います。
- 失敗した作成・削除の後処理: map 書き込みや書き戻しの間に受信した RT4 が古い entry を参照した可能性があるため、BGP applier が segment を map から読み直します。失敗 RPC で DF が変わらないよう通常は DF を選び直しませんが、保存中にその segment の DF 選出が実行されていた場合は書き戻しで上書きされたため applier が選び直します。
- `df-set` / `df-clear`: map の DF を書き換えてから保存します。保存に失敗したら前の DF に戻して `internal` を返します。保存中に DF 選出が実行されていた場合は、失敗した作成と同じく選び直します。成功時も同様です。
- 並行動作: BGP の経路適用は state file の書き込み中も止まらず、DF 選出が待つのは RPC による map 書き込みだけです。RPC 自体は `esi_map` と state file を 1 件ずつ直列に更新します。

map 書き込みと保存の間で daemon が強制終了した場合、pin の有無にかかわらず次の起動は `state.json` の内容で始まります。復元処理が全 record を書き込み、未記録 entry を削除するためです。そのため未完了の作成は復元されず、未完了の削除は取り消されます。ただし graceful restart では DF を保持するため、成功を返していない `df-set` の DF が保持終了まで残ることがあります。

- `runtime_ethernet_segments` がない `state.json` は、保存済み Ethernet Segment なしとして読み込みます。
- この版が知らない field を持つ記録、解釈できない ESI (全 0 を含む)・address・`redundancy_mode`、重複する ESI がある `state.json` は起動を拒否します。
- この field を知らない旧版の `vinberod` は読まずに起動し、次の保存で消去します。旧版へ戻す前に `state.json` を控え、Ethernet Segment は作り直してください。

### VRF の ingress policy

`vinbero vrf policy` (`VrfSetPolicy`) で設定した ingress policy (default-deny と deny action) は `runtime_vrf_policy` に保存します。policy は daemon 全体で 1 つです。

```json
"runtime_vrf_policy": {"default_deny": true, "deny_action": "drop"}
```

- config file に `vrfs.default_deny` または `vrfs.deny_action` の key が記述されている場合、値が既定値と同じであっても policy は config の所有になります。このとき `vrf policy` での変更はメモリと data plane に反映しますが保存せず、次の起動で config の値に戻ります。保存済み policy があれば `state.json` から削除し、warning を 1 行出します。
- config に policy の記述がなければ、起動時に config の VRF を読み込んだ後、`ingress_vrf_map` と policy を書き込む前 (XDP attach より前) に保存済み policy を復元します。attach 後の最初のパケットから復元した policy が効きます。

RPC は data plane と `state.json` の両方を書けた場合だけ成功を返します。保存に失敗したらメモリと data plane を前の policy に戻し、`internal` を返します。

- `runtime_vrf_policy` がない `state.json` は、保存済み policy なし (config の値を使用) として読み込みます。
- この版が知らない field を持つ記録や、`deny_action` が `drop` / `pass` 以外の記録がある場合は起動を拒否します。
- この field を知らない旧版の `vinberod` は読まずに起動し、次の保存で消去します。

Ethernet Segment と ingress policy の保存も、binding と同じ仕組みです。`state.json` の rename 完了後に directory の fsync だけが失敗した場合は、RPC がエラーを返してもファイルが新しい内容になっていることがあります。次回 `state.json` を書き込む際にメモリの内容と一致します。

### auto-advertise の service SID

REPLACE-CSID locator の更新では、記録に保存する値は従来どおり SID のアドレスです。通常再起動でも graceful restart でも、exporter は記録と一致する pin 済みの /128 を引き継ぎます。続いて function までの短い prefix を登録し、/128 を hold の印を残さず削除します。印が残ると argument 0 のパケットが新しい prefix に届かないためです。途中で停止して両方の entry が残った場合も、次の起動で移行を完了します。保存済み SID の prefix を登録できない場合は警告を出し、その SID だけ /128 と argument 長 0 を維持します。競合を解消するか map に空きを作って再起動すると再び移行を試みます。

旧版へ切り戻す場合は、新版を止める前に対象経路の広告を取り消し、対向が古い経路を破棄するのを待って service SID の短い prefix が消えたことを確認してください。旧版は /128 だけを自身の entry とみなすため、pin した短い prefix が残ります。また、graceful restart で対向が新しい argument 長の経路を保持している間は、旧版の /128 に一致しない 0 以外の index が届くことがあります。uB6 未対応の旧版は pin した entry を通常の End.B6.Encaps として扱うため、切り戻し前に `END_B6_ENCAPS_NEXT` と `END_B6_ENCAPS_REPLACE` の SID もすべて削除してください。

auto-advertise の exporter が生成した service SID は、対象の VRF 名とともに `service_sids` に SID 順で保存します。EVPN の場合は `bd_id` も併せて記録します。対象は L3 の End.DT4 / End.DT6 / End.DT46 と EVPN の End.DT2 / End.DT2M です。SID を作成すると記録を追加し、VRF の unbind や bridge の detach など明示的な無効化で削除します。daemon の通常終了 (`SIGTERM` など) では記録を残すため、`pin_maps` や `graceful_restart` の有無にかかわらず次回起動でも同じ VRF や bridge domain に同じ SID 値を再割り当てします。

```json
"service_sids": [
  {"sid": "fd00:1:1:10::", "vrf": "vrf-a", "behavior": "End.DT4"},
  {"sid": "fd00:1:1:11::", "vrf": "vrf-a", "behavior": "End.DT6"},
  {"sid": "fd00:1:1:12::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2"},
  {"sid": "fd00:1:1:13::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2M"}
]
```

daemon 起動時の扱いは次のとおりです。

- 通常再起動 (`graceful_restart: false`): 起動時に有効な VRF binding と bridge domain の保存済み SID を、新規 VRF や plugin 復元より先に locator 上で予約し、exporter がその SID で entry を作り直します。binding の `default_locator` を変更した場合や、別の固定 SID・plugin に function を取られている場合は新しい SID を採番して記録を更新します。起動後に無効になっていた VRF や bridge domain の古い記録は自動で整理します。
- `graceful_restart: true` での引き継ぎ: pin 済み entry が残っている起動ではそのまま引き継ぎ、ホスト再起動後など bpffs が空のときは通常再起動と同じく保存済み SID で作り直します。
  - End.DT4 / End.DT6 / End.DT46 の引き継ぎ条件は、記録の VRF 名と behavior が一致し、その VRF device の ifindex が entry の ifindex と一致することです。
  - EVPN の End.DT2 / End.DT2M は、bridge domain を再有効化する際に behavior と locator が一致し、`service_sids` に同じ behavior と `bd_id` が記録されており、かつ entry の `bd_id` と bridge の ifindex がその bridge domain と一致する場合だけ引き継ぎます。一致する entry がない bridge domain には、保存済み SID を優先して割り当てます。
  - 掃除前に locator を `--force` で削除し、同名で別の prefix や構成の locator を作り直した場合は、新しい locator に属さない前の SID を引き継がず新規に割り当て、前の SID は掃除で消します。同じ prefix と構成で作り直した locator は残存 entry の function を取り込んで SID を引き継ぎます。device の照合対象は予約できて記録が一致する SID だけで、対象外の entry は掃除まで転送を続けることがあります。
- 無効な L2 service SID の即時削除: `graceful_restart: true` かつ pin 済み entry がある起動で、前回の End.DT2 / End.DT2M のうち `bd_id` と bridge ifindex の組がどの bridge domain とも一致しなくなったもの (bridge を作り直した場合など) は、bridge domain を有効にする前に即時削除を試みます。削除により、対向の stale 経路が送るパケットが誤った bridge に decap されず drop されます。削除した SID ごとに `graceful restart: the bridge domain an L2 service SID of the earlier run was minted for no longer has the bridge device it decaps into; removing the SID now` を警告出力します。locator が未登録の entry、同じ behavior と `bd_id` の記録がない entry、および EVPN export をやめた bridge domain の entry は掃除まで残します。
- 無効な L3 service SID の即時削除: 同様に、記録された VRF が存在しないか VRF device の ifindex が entry と異なる場合は、別の VRF への誤 decap を防ぐため起動時に即座に削除し、SID ごとに `graceful restart: the VRF a service SID of the earlier run was minted for no longer has the device it decaps into; removing the SID now` をログに出します。削除できなかった SID は掃除まで残りますが、どの VRF も引き継ぎません。
- 記録がない SID: `service_sids` のない `state.json` から起動した場合や、記録を書けないまま daemon が停止した場合は、`graceful_restart: true` でもどの VRF も引き継がず新しい SID を作って広告します。前回の SID は掃除で消し、SID ごとに `graceful restart: no record names the VRF of a service SID of the earlier run` をログに出します。
- 記録の保存失敗: SID の作成と削除は止めず、warning を出して変更をメモリに保持し、次の `state.json` 保存時に書き出します。
- 互換性: この版が知らない field を持つ記録は起動を拒否します。SID、VRF / `bd_id`、behavior を解釈できない記録は warning を出して読み飛ばします。`service_sids` 自体を知らない旧版は読まずに起動して次の保存で消去します。`service_sids` は読むが `bd_id` を知らない版へ downgrade する場合、EVPN 記録 (`bd_id` 付き) があると未知 field として起動拒否されるため、事前に EVPN 記録を取り除くか `state.json` を控えてください。

`graceful_restart: true` で pin 済み entry と link が残っている間は、daemon の停止中も前回の program が前回の entry で転送を続けます。その間に別の VRF が同じ ifindex で作られると、再起動して該当 SID を削除するまでの間、その SID 宛てのパケットはその VRF に decap されます。

### operator の BGP 広告・MUP・local SR Policy

API から登録した次の BGP 制御状態は、`pin_maps` の有無にかかわらず `state.json` に保存します。

- `runtime_sr_policies`: `SrPolicyCreate` と `SrPolicyUpdate` で登録した local SR Policy (`advertise: true` の有無と route target を含む) です。`SrPolicyDelete` で削除されます。
- `runtime_mup_routes`: `MupCreate` と `MupUpdate` で登録した local MUP 経路 (ISD / DSD / T1ST / T2ST) です。`MupDelete` で削除されます。
- `runtime_bgp_routes`: `BgpRouteService` (`bgp advertise-vpn`、`advertise-unicast`、`advertise-sr-policy`、`advertise-evpn-*`、`advertise-mup`) で手動広告した経路です。対応する `bgp withdraw*` で削除されます。

挙動は次のとおりです。

- 復元は `--bgp-enabled` を付けて起動した場合だけ実行します。GoBGP speaker の起動と locator・VRF binding・cplane plugin の復元が終わった後、BGP neighbor への接続 (`addBGPPeersThenListen`) より前に復元するため、初回 Update と End-of-RIB の前にすべての経路が RIB へ載ります。再起動後も `sr-policy list`、`mup list`、および `withdraw` / `delete` RPC をそのまま利用できます。`--bgp-enabled` なしで起動した場合は、これらの field に触れず `state.json` の記録をそのまま残します。
- RPC は全 entry を処理した後に `state.json` を 1 回だけ保存します。作成・更新 RPC は entry ごとに applier・GoBGP・メモリへ反映してから保存し、保存に失敗した場合は全 entry の変更を逆順にロールバックし、変更があった entry ごとにエラーを返します。削除・withdraw RPC はメモリから記録を消して保存した後に withdraw し、保存失敗時は何も withdraw せず対象 entry ごとにエラーを返します。保存後に withdraw が失敗した entry は記録を戻して再保存します。
- 削除・withdraw RPC 内で前の entry と同じ鍵を指す後続 entry は何もせず、前の entry と同じ結果を返します。ただし `SrPolicyDelete` では、前の entry が削除できていれば policy 不在エラーを返します。
- client が request を取り消すか期限切れになった場合、未処理の entry は処理せずエラーを返し、処理済みの entry だけを保存します。RPC の途中で `vinberod` が停止するとその RPC の変更は失われることがありますが、以前の保存分は残ります。`MupService`、`SrPolicyService`、`BgpRouteService` の変更 RPC は直列に実行されます。一覧 RPC は待たずに処理済み entry を返すため、後の保存失敗でロールバックされる entry が一時的に見える場合があります。
- これらの field にこの版が知らないキーが含まれる場合は、ほかの runtime record と同じく起動を拒否します。
- 以前の版が T1ST を TEID ごとに保存したため同じ `{RD, prefix}` の記録が `runtime_mup_routes` や `runtime_bgp_routes` に複数残っている場合、または `teid_len` より後ろのビットだけが違う T2ST 記録が複数ある場合は、復元可能な記録のうちファイル末尾に最も近いもの (記録は RD、prefix、gNB endpoint、TEID の順) だけを復元します。それより前の記録は残した記録の TEID とともに warning を出して `state.json` から削除し、復元できなかった記録は残します。`mup create` と `bgp advertise-mup` の両方に同じ鍵が残っている場合は、`bgp advertise-mup` を復元できればそちらを、できなければ `mup create` を残し、もう一方を warning を出して削除します。
- MUP 経路の記録は、route target の取得元が要求指定 (`route_targets_from: request`、`route_targets` を保存) か VRF binding (`route_targets_from: binding`、`route_targets` は空) かを保持します。binding 由来は起動時の binding から route target を求めます。この項目を持たない旧版の記録は、`route_targets` が現在の binding の export RT と一致すれば `binding`、異なれば `request` として `state.json` を書き直します。たまたま binding と一致していた指定 RT を固定したい場合は、route target を指定して `mup update` または `bgp advertise-mup` で送り直してください。なお、旧版は `route_targets_from` を認識できないため現行版の `state.json` では起動できません。
- `next_hop` を指定しない `mup create` の経路は `bgp.global.next_hop` で広報し、記録には next hop を保存しません。`bgp.global.next_hop` を変えて再起動すると新しい値で広報され、広報中の next hop は `mup list` で確認できます。`mup list` の出力をそのまま `mup update` に渡すとその値で固定されます。旧版の記録は保存済みの next hop をそのまま使うため、`bgp.global.next_hop` に追従させたい場合は `next_hop` を省いて `mup update` を実行してください。
- ISD は SID Structure を、DSD は End.DT* の behavior を、SID を覆う SID function から取得します。詳細は [広報の wire format](srv6_bgp.md#広報の-wire-format) を参照してください。`pin_maps.enabled: false` では `sid create` で作った SID function が再起動で消えるため、復元した経路は SID function を作り直すまで locator 由来の構造 (DSD は address family に応じた End.DT4 / End.DT6) で広報されます。SID function を作り直すと、その function から導いた値で再広報します。

### runtime の BGP peer・policy・IRB

API から登録した BGP の peer・policy の状態と IRB も、`pin_maps` の有無にかかわらず `state.json` に保存します。

- `runtime_bgp_peers`、`runtime_bgp_peer_groups`、`runtime_bgp_dynamic_neighbors`: `PeerAdd` / `PeerUpdate`、`PeerGroupPut`、`DynamicNeighborAdd` で追加した peer、peer group、dynamic neighbor の範囲です。`PeerEnable` / `PeerDisable` の admin state も含みます。認証は `file:` または `env:` の参照として保存し、secret 本体は保存しません。それぞれ対応する Delete RPC で削除されます。
- `runtime_tcp_ao_keychains`: `TcpAoKeychainPut` で登録した TCP-AO keychain と master key への参照です。`TcpAoKeychainDelete` で削除されます。
- `runtime_bgp_defined_sets`、`runtime_bgp_policies`、`runtime_bgp_policy_assignments`: `BgpPolicyService` で登録した defined set、route policy、policy assignment です。
- `irbs`: `VrfIrbAttach` で bridge domain に付けた IRB (L3 VRF、anycast gateway の MAC とアドレス、mode、ARP / ND suppression) です。`VrfIrbDetach` で削除されます。

復元と検証のルールは次のとおりです。

- BGP の記録は `--bgp-enabled` 付きで起動したときだけ、GoBGP speaker 起動後・listen 前に復元します。復元順は defined set、policy、policy assignment、keychain、peer group、peer、dynamic neighbor の範囲です。`--bgp-enabled` なしの起動ではそのまま保持します。IRB は毎回の起動で、使用する bridge と VRF の後に復元します。
- config file が同じ名前、アドレス、または prefix で宣言するようになった BGP 関連の記録は config を優先し、保存済み記録は警告を出して削除します。
- 未知のキー、parse 不能な値、この起動で組み込む記録の解決できない認証参照、設定できない IRB がある場合は起動を拒否します。エラーが示す記録を `state.json` から修正または削除して起動し直してください。また、keychain に存在しない `send_id` を持つ peer の保存は API で拒否されます。`TcpAoKeychainPut` は peer や peer group (pending の peer を含む) が参照中の `send_id` を落とす更新を拒否し、`TcpAoKeychainDelete` は使用中の keychain の削除を拒否します。

参照先が欠けた記録 (pending 状態) は次のように扱います。

- 保存済みの peer、peer group、dynamic neighbor 範囲が今回の起動にない要素 (peer group、TCP-AO keychain や `send_id`、削除された opaque family、peer group が参照する policy、認証・import 保護が不整合になった peer group) を参照している場合は、起動を拒否せずその記録と従属する peer・範囲を外し、記録ごとに warning を 1 つ出します。
  - 外した記録は `state.json` に残り、`vinbero bgp peer`、`bgp peer-group`、`bgp dynamic-neighbor` の `list` で理由付き `pending` として表示されます。削除は可能で、不足要素が揃った最初の起動で組み込まれます。
  - pending の peer は GoBGP へ administratively down の neighbor として登録し、dynamic neighbor の範囲に奪われないようアドレスを保持します。pending peer を削除するとこの neighbor も消えます。
  - config や API の dynamic neighbor 範囲が pending 範囲を含む場合、または pending の peer・assignment のアドレスを保持する neighbor を登録できなかった場合は、その範囲も登録を待ち `list` と warning に理由を示します。pending 範囲、登録待ち範囲、保持できなかったアドレスのいずれかを含む範囲は新規追加できません。config の範囲が登録を待つ間、対象 peer group への `PeerGroupPut` と `PeerGroupDelete` は拒否されます。不足設定を戻すか pending 記録を削除して再起動してから変更してください。
  - pending の peer は update・enable・disable・reset できず、pending の peer group には peer も範囲も追加できません。`PeerGroupPut` で pending peer group を置き換えて組み込んでも、所属する pending の peer・範囲は次の起動まで待ちます。なお、config file の peer・範囲が pending の保存済み peer group を参照している場合、または config の peer group が pending の保存済み policy を参照している場合は起動を拒否します。
- 今回の起動にない defined set や family を参照する保存済み policy、および存在しない policy や pending policy を参照する policy assignment も、組み込まず記録ごとに warning を 1 つ出します。`state.json` に残り、`bgp policy list` と `bgp policy assign list` で `pending` として表示されます。削除でき、`BgpPolicyPut` と `BgpPolicyAssignmentSet` で置き換えて組み込めます。ただし pending policy を参照する assignment は作成できません。pending の assignment は、保存された default action が accept でも経路を一切通しません。
  - peer アドレス対象の pending assignment は、そのアドレスを閉じたまま保持します。既存 peer は administratively down で追加し、peer がないアドレスにはローカル ASN の administratively down neighbor を登録して dynamic neighbor から保護します。`vinbero bgp peer list` に理由が表示され、対象アドレスでは peer の update・enable・disable・reset・削除・追加ができません。ほかの peer には影響しません。
  - link-local アドレス対象の pending assignment と global assignment は、該当する peer についてその向きの経路をすべて拒否します。
  - 記録を削除せずに復旧するには、不足している policy や peer group を config または API (`vinbero bgp policy put`、`vinbero bgp peer-group put`) で追加し直し、`vinberod` を再起動します。policy を入れ直しても、参照する pending assignment は次の起動まで保持・拒否を続けます。
  - pending の peer を削除して登録し直す場合は、削除から再登録の間に dynamic neighbor 範囲へ取り込まれるのを防ぐため、必ず先に接続相手を止めるか対象アドレスを含む dynamic neighbor 範囲をすべて削除してください。API 追加分は `vinbero bgp dynamic-neighbor delete` で消し、config 宣言分はファイルから削除して再起動します。
    1. `vinbero bgp policy assign set` または `delete` で対象アドレスの pending assignment をそれぞれ設定・削除します。両方向とも pending でなくなると assignment による保持が解除されます。保持 neighbor の削除失敗や既存 peer の enable 確認失敗が応答に出た場合は、peer の状態を確認し必要なら enable または再起動してください。
    2. 続いて pending の peer を削除し、必要なら登録し直してから、接続相手の動作再開または範囲の復元を行います。

RPC のロールバック、soft reset、互換性の扱いは次のとおりです。

- runtime peer への RPC で GoBGP が変更を受け付けた後の処理 (policy の override や admin state の 2 秒待ち) に失敗した場合、GoBGP 側も記録の内容へ戻します。`PeerAdd` は削除、`PeerUpdate` は旧設定の復元、`PeerEnable` / `PeerDisable` は旧 admin state の復元を行い、復元に失敗した場合はログへエラーを出します。`PeerUpdate` の失敗時に GoBGP から消えて再追加できなかった peer は記録も削除します。config で宣言した peer への `PeerEnable` / `PeerDisable` は保存せず、失敗時も GoBGP の状態を戻しません。`PeerAdd` は実行中に client が待機を中断しても最後まで完了させます。
- policy assignment 変更後の soft reset に失敗した場合 (dynamic neighbor の切断など) は、変更自体は有効なため保存し、RPC は reset のエラーを返します。`vinbero bgp peer reset --neighbor <peer> --direction soft-in` (または `soft-out`) でやり直してください。global assignment の場合は peer ごとに実行します。
- `do_soft_reset_in` を付けた `PeerUpdate` (`vinbero bgp peer update --do-soft-reset-in`) は、GoBGP が inbound soft reset が必要と判断したときに reset も実行し `needs_soft_reset_in: false` を返します。付けなければ reset せず `needs_soft_reset_in` で要否を返します。reset だけが失敗した場合は更新を保存して reset エラーを返すため、上記の `soft-in` コマンドでやり直してください。outbound 側はどの更新でも自動 reset しないため、export policy が変わった場合は `needs_soft_reset_in` の値にかかわらず手動で `soft-out` を実行してください。
- これらの field より古い `vinberod` (v0.1.1 以前) は読まずに起動し、次の保存で消去します。downgrade 前に `state.json` を控えてください。
- `runtime_bgp_peers` に `passive_set`、`ebgp_multihop_set`、`add_paths_receive_set` のいずれかがあると前の版は起動しません。downgrade 前に `vinberod` を止め、`state.json` を控えたうえでこれら 3 キーを削除してください。前の版では `passive: false` と `ebgp_multihop: 0` は peer group の設定を引き継ぎ、ADD-PATH receive は `families` 省略時だけ引き継ぐため、対象 peer の設定を確認してください。

### 1 つの host で複数の vinberod

1 つのホストで複数の `vinberod` を起動する場合は、`settings.state_path`、`settings.pin_maps.path`、`settings.cplane_plugins.path` をすべてインスタンスごとに分けてください。`pin_maps.enabled: false` の場合でも、起動時に `pin_maps.path` 下の `links/` から残留 link を外し、そこに pin された制御 map を削除するためパスを分離する必要があります。詳細は [`pin_maps.enabled: false`](#pin_mapsenabled-false-default) を参照してください。`state.json` を共有すると、他 daemon の回線を自身の interface と照合して消してしまいます。さらに他 daemon の locator、Ethernet Segment、policy まで取り込んでしまいます。XDP / TC plugin の記録は `state.json` と同じ directory の `xdp-plugins/` に置かれるため、plugin を登録する場合は `settings.state_path` を directory 単位で分けます。なお、`xdp-plugins/` と `cplane_plugins.path` の 2 つの directory には lock を取りません。

control-plane plugin の store は登録時の scope に `observe` と `advertise_prefixes` を保存します。ホストの観測または `advertise_prefixes` を指定すると manifest version 7 を使い、`publish` capability または `plugin:` の観測を指定した場合は version 9 が必要です。保存された version を読めない旧 daemon は登録を復元せず、ディスク上の grant をそのまま残します。再起動時にはその時点の quota、locator、他 owner の grant と照合し、競合した plugin は復元せず `vinbero plugin cplane stats` に理由を表示します。graceful restart の有無にかかわらず、新しい instance にはその時点の観測値を渡します。link、kernel 経路、BGP session の snapshot は store に保存しません。

`vinberod` は起動の最初に、state file 隣の `<state_path>.lock` と pin directory の両方へ排他 lock (`flock`) を取得し、プロセス終了まで保持します。state file は親 directory の symbolic link をたどった先で、pin directory は `..` を正規化したパスでそれぞれ lock します。そのため、別表記で同じ実体を指しても同一の lock になります。state file 自体が symbolic link の場合は初回保存で通常ファイルへ置き換わるため、リンク先ではなくその entry 自体を lock します。ほかの `vinberod` が使用中であれば何も読み書きせずに起動を止めます。共有したまま 2 つ目を起動すると、稼働中 daemon の pin 済み link や BGP entry を破壊するおそれがあるためです。

```text
another vinberod is running with the state file /var/lib/vinbero/state.json: give each vinberod on a host its own settings.state_path
```

pin directory は、`pin_maps` の有効・無効にかかわらず前回の残留 link と制御 map を掃除するため作成してから lock します。`pin_maps.enabled: false` で bpffs が利用できない環境だけは、state file のみ lock します。

state file の directory に書き込めない場合 (read-only、容量不足、権限不足) も起動自体は続行します。lock file がすでに存在すればそれを lock し、取得できなければ起動を止めます。lock file がない場合は warning を出して pin directory のみ lock します。この場合、後で書き込めるようになっても再起動するまで state file は lock されません。

BGP の `ipv4_unicast` または `ipv6_unicast` を受信する `vinberod` と同じ netns 内では、BGP を有効にした別の `vinberod` を動かさないでください。kernel へ書き込んだ経路の所有者を区別できず、一方の起動・停止で他方の経路が消えてしまいます。詳細は [IPv4 と IPv6 unicast の経路](srv6_bgp.md#ipv4-と-ipv6-unicast-の経路) を参照してください。

## BPF map: in-memory vs pinned

SRv6 の制御状態 (`sid_function_map`、`sid_aux_map`、`headend_*_map`、`fdb_map`、`bd_peer_map`、`bd_peer_reverse_map`、`dx2v_map`、`sr_policy_map`、`sr_policy_lists_map`、`ecmp_group_map`、`ecmp_path_map`、`ecmp_group_owner_map`) は daemon が所有する eBPF map に格納します。永続化の挙動は `settings.pin_maps.enabled` で切り替えます。

### `pin_maps.enabled: false` (default)

- daemon の終了と同時に map が消滅し、データは残りません。
- 次回起動時は空の map から開始し、既存エントリの引き継ぎは一切行いません。
- クライアント側 (API caller) が制御状態を保持している前提のモードです。
- SID の保留 (`settings.sid_hold_time_sec`) も daemon 終了で消え、次回起動時には引き継ぎません。保留時間を設定している場合は起動時に warning が出ます。詳細は [configuration.md](configuration.md#settingssid_hold_time_sec) を参照してください。
- 以前に `pin_maps.enabled: true` で稼働した際に `pin_maps.path` へ残された制御 map (`pinnedControlMaps`、`pinnedRebuiltMaps`、`sid_function_ident_map`) は、今回の起動完了時 (RPC server の listen 時点) に削除してログに出します。今回の変更は古い pin に反映されないため、放置すると後で `pin_maps.enabled: true` に戻した際に古い状態 (削除済み entry を含む) が復活してしまうためです。
  - 起動完了前に失敗した場合は pin を残すため、その後で `pin_maps.enabled: true` に戻せば状態を引き継げます。ただし前回の link は起動の最初に外れます。
  - `links/` は [graceful restart](#graceful-restart) の規則に従い起動の最初に外します。外せなかった link の program はロード時の map を使い続けます。
  - 削除できない pin があっても daemon は停止しません。warning にパスが出るため、`pin_maps.enabled: true` に戻す前に手動で削除してください。

大量の SID を扱う環境では、外部 DB や Kubernetes CRD などに正本を置く external SoT モデルが適しています。daemon の起動時に一括で再投入して状態を復元します。

### `pin_maps.enabled: true`

`cilium/ebpf` の `PinByName` を使い、対象の制御 map (`pkg/bpf/bpf.go` の `pinnedControlMaps`) を `<path>/<map_name>` に pin します。`path` のデフォルトは `/sys/fs/bpf/vinbero` で、指定した値をそのまま使います。絶対パスなら `/sys/fs/bpf/vinbero/sid_function_map` のようになり、相対パスは `vinberod` の working directory 基準です。指定先が bpffs でない場合は pin に失敗し、ロードがエラーになります。

`esi_map` と `esi_peer_map` (`pinnedRebuiltMaps`) も同様に pin します。中身は graceful restart 以外の起動ごとに [Ethernet Segment](#ethernet-segment) の手順で組み立て直します。そのため [互換条件](#pin-の互換条件) を満たさない pin があっても起動は止めず、警告を出して削除したうえで新しく作成します。

起動・終了時の挙動は次のとおりです。

- daemon 起動時: pin dir に map がなければ新規作成して pin し、既にあれば [互換条件](#pin-の互換条件) を確認したうえで再利用します。
- daemon 終了時: ユーザ側の FD は閉じますが、bpffs の pin が FD を保持するため kernel 上の map は残ります。
- 同じ pin dir で再起動すると、vinberod は map を開き直し、書き込みを受け付ける前に owner の記録を調べます。

```yaml
settings:
  pin_maps:
    enabled: true
    path: /sys/fs/bpf/vinbero
```

前提として、`mount -t bpf bpf /sys/fs/bpf/` などで `/sys/fs/bpf` が bpffs としてマウントされている必要があります。netns 内で動かす場合は、その netns の mount namespace でも同様にマウントしてください。

### map の更新が途中で止まったときの復旧

owner 用の map がある場合、vinberod は転送用の entry を書く前に owner を記録します。
削除するときは、entry を消してから owner の記録を消します。
この途中で vinberod が止まって owner の記録だけが残ると、前の owner が戻らなくても次の起動時にその記録を消します。
map を調べられない場合や、残った記録を消せない場合は、起動を中止します。

- L3 headend、MUP uplink、local SID は、LPM trie で prefix が完全に一致するかどうかを調べます。たとえば、ある VRF に IPv6 の /48 があり、その中の /64 に予約だけが残っていれば、/48 の owner はそのままで /64 の予約を解除します。
- BD peer が消えていれば、その peer の逆引きと ESI の entry を消してから index を解放します。
- ECMP group が消えていれば、その group の path を消してから ID を解放します。
- FDB に RPC や経路の設定で入る entry は静的です。登録前や削除直後に同じ MAC を学習すると、学習した entry に以前の owner の記録が残ることがあります。起動時には、owner が RPC でも記録だけを消します。

v0.2.0 と v0.2.1 は、`pin_maps.enabled: false` で起動すると、BD peer より先に owner の pin を外していました。
その間に停止し、次の起動で pin を有効に戻すと、owner の記録がない BD peer が残ることがあります。
現在は peer の pin を先に外します。
owner の記録がない flood peer は operator が登録した可能性があるため、vinberod はその peer を残します。
起動時の警告には、BD と slot を示す `bd_id` と `index` が出ます。
EVPN はその slot も逆引き entry も引き継げません。
ECMP group から Ethernet Segment 用と分かる peer は、従来どおり EVPN の掃除の対象です。
不要な peer を削除する前に、BD 全体を確認してください。
`vinbero peer delete --bd-id 100` は、BD 100 の flood peer のうち、operator が登録したものと owner の記録がないものをすべて削除します。

unicast 専用の範囲（64〜127）を使うのは EVPN と plugin だけです。
この範囲に owner の記録がない peer が残っていれば、vinberod は起動時にその peer を逆引きと ESI の entry ごと削除します。
これで slot と対向 PE の送信元アドレスを再利用できます。

以前の版が trigger を復旧したときに、headend の owner を記録する key に prefix の外の host bit が残った場合があります。
entry の書き換えで host bit が変わっていれば、古い記録を消します。
書き換え後に host bit をゼロにした key で記録された owner はそのまま残します。
元の key が転送用の entry と全バイト一致すれば、vinberod は host bit をゼロにした key に記録を写してから、元の記録を消します。
コピー先の key がまだなければ、owner の map に 1 件分の空きが必要です。
空きが足りない場合や、転送用の entry と一致する key とその host bit をゼロにした key で owner が異なる場合は、起動を中止します。

aux index は、データを書き込む前に owner を記録し、データをゼロで消去してから解放します。
どの SID も参照していない built-in の aux は起動時に回収します。
plugin は SID に結び付けずに aux index を予約できるため、独立 aux は残します。

vinberod v0.2.0 と v0.2.1 では、IPv4 または IPv6 の headend を書いてから owner を記録するまでに停止すると、転送用の entry だけが残ります。
この entry は引き続き転送に使われますが、owner ごとの掃除では見つかりません。
operator が登録した可能性があるため、vinberod は entry を残し、VRF ID と prefix を添えて警告を出します。
ただし、すでに存在しない VRF の entry は起動時の掃除で削除します。
また、plugin 専用の ECMP group を参照する trigger なら、plugin はその group から owner を復元できます。

owner の記録がない間、この entry を書き換えたり削除したりできるのは、headend の RPC を使う operator だけです。
BGP や plugin に prefix を使わせるには、警告に出た VRF の entry を確認し、不要なら削除します。
たとえば、`tenant-a` の IPv4 の entry は次のコマンドで削除できます。

```sh
vinbero headend-v4 delete --trigger-prefix 192.0.2.0/24 --vrf tenant-a
```

IPv6 には `headend-v6` を使います。
global VRF では `--vrf` を省きます。
plugin が保護された prefix に headend group を移そうとすると、vinberod は元の group を撤去する前に変更を拒否します。
pin された plugin の MUP uplink がこの prefix に gate を必要とする場合、vinberod は gate への参照を保持し、VRF ID と prefix を添えて警告を出します。
prefix が空けば、plugin は gate を設置できます。

起動時の log には、owner の記録がなくて残した headend と flood peer、設置できなかった gate の key が残ります。
解除した予約、削除した ECMP path、owner の記録がなくて削除した unicast peer、削除した BD peer の逆引きと ESI の entry も記録します。
種類ごとに 32 件まで記録し、残りは省略した件数を示します。

### pin 対象外の map

次の map は永続化の対象外です。

- `stats_map`、`slot_stats_*` (5 本): カウンタは再起動時にリセットする設計です。
- `scratch_map`、`tailcall_ctx_map`: per-CPU の一時領域です。
- `sid_endpoint_progs`、`headend_v4_progs`、`headend_v6_progs`、`headend_l2_progs`、`service_return_progs` (PROG_ARRAY): プログラム FD が起動ごとに異なるため、次のプロセスへ引き継ぐ形では pin しません。`graceful_restart` 有効時のみ、attach したまま残る旧プログラムのため 5 つすべてをロードごとの名前で pin します。詳細は [XDP program の attach](#xdp-program-の-attach) を参照してください。
- `ecmp_live_map`: prober の生死判定は意図的に pin しません。再起動前の古い判定で path が blackhole にならないよう、prober が再登録するまでは miss を全 path live として扱います。
- `local_prefix_v4_map`、`local_prefix_v6_map`: VRF の connected prefix と自アドレスは、起動のたびに program の attach (graceful restart では device 引き継ぎ) の前に kernel の table から読み直します。詳細は [vrf.md](vrf.md#connected-prefix-と自分のアドレス) を参照してください。

### in-memory の採番と pin された参照

pin されるのは map 本体だけで、control plane 側の採番状態は再起動で失われます。`sr_policy_map` の `policy_id` は applier がメモリ上で採番しますが、その id を参照する `headend_*_map` のエントリは pin で生き残ります。単純に 0 から採番し直すと、残存エントリが指す id を新しい policy へ割り当ててしまいます。その結果、BGP が再広告してエントリを上書きするまで無関係な transport SID list への誤転送が続きます。

これを防ぐため、applier は起動時に `HighestSRPolicyIDInUse` で pin 済みの状態が参照している最大の `policy_id` を調べ、その次の値から採番を再開します。参照元は `sr_policy_map` の key (install 済み policy) と、`headend_v4/v6_map` および `ecmp_path_map` が持つ `policy_id` (実際の参照) の 2 つです。誤転送を防ぐうえで本質的なのは後者です。policy が withdraw 済みで `sr_policy_map` に entry がなくても、headend 側が id を指したままなら再利用できません。ECMP group では各 path が個別の `policy_id` を持ちますが、headend エントリに写るのは先頭 path の id だけです。そのため、2 番目以降の path だけが特定の id を参照している場合もあります。

`graceful_restart` 無効時は生き残った id を使い切りにし、対応する policy が再広告されると新しい id を採番します。`graceful_restart` 有効時は `{color, endpoint}` と `policy_id` の対応を `state.json` に保存し、再受信した policy に同じ id を戻します。id は `uint32` のため枯渇は実用上問題になりません。

`--bgp-enabled` かつ `graceful_restart` 無効の起動では、起動処理が前回の trigger と ECMP group を消した後、経路受信前に BGP applier が前回の `sr_policy_map` entry を削除します。ただし、`headend_v4/v6_map` の trigger や `ecmp_path_map` の path がまだ参照している entry は残します。削除に失敗した entry や起動時に map を読めなかった場合の掃除全体は、[書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行) でやり直します。同様に、起動処理で消せなかった前回の ECMP group も id を再利用せずに再試行で削除し、すべて消えた後でその path だけが参照していた `sr_policy_map` entry を削除します。この掃除により、再起動を重ねても `sr_policy.capacity` が古い entry で埋まるのを防ぎます。`graceful_restart` 有効時は [graceful restart](#graceful-restart) の掃除まで entry を残します。BGP 無効起動では次の `--bgp-enabled` 起動まで残りますが、BGP の trigger は起動処理が消すため参照元はありません。

### pin の互換条件

起動時に pin dir に同名の map がある場合、Vinbero は利用前に現在のビルドが宣言する定義と次の 5 項目が一致するかを検証します。

- map の型
- key のサイズ
- value のサイズ
- `max_entries`
- flags

移行処理の後も不一致が残る場合は起動を拒否し、entry の別レイアウトへの変換は行いません。例外として、`sid_function_owner_map` の差分が容量不足だけで、ほかの制御 map に互換性がある (または移行可能である) 場合はロード前に拡張します。縮小はできません。flag の差分が `BPF_F_RDONLY_PROG` の追加だけの場合は [`BPF_F_RDONLY_PROG` への移行](#bpf_f_rdonly_prog-への移行) で自動移行します。また、`esi_map` と `esi_peer_map` は起動時に再構築するため、互換性のない pin を作り直せます。不一致時のエラーには、対象 map 名、pin dir、および `cilium/ebpf` が報告する差分 (`KeySize: 8 changed to 12` など) が出力されます。

```
pinned maps in /sys/fs/bpf/vinbero do not match this build (headend_v4_map, headend_v4_owner_map): rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): ...
```

key サイズも互換条件に含まれます。たとえば `headend_v4_map` / `headend_v6_map` とそれぞれの owner map の key は `{prefixlen, vrf_id, prefix}` で、IPv4 は 12 byte、IPv6 は 24 byte です。レイアウトの詳細は [plugin-sdk.md](plugin-sdk.md#headend-map-の-key) を参照してください。key レイアウトが異なるビルドで作られた pin は本体と owner map の両方で拒否されるため、本体だけを削除しても起動できません。

不一致が起きる主な原因は次のとおりです。

- `settings.entries.*.capacity` を変更して `max_entries` が変わった
- map の key または value の struct レイアウトが異なる Vinbero に入れ替えた (plugin SDK の `VINBERO_SDK_VERSION` が BREAKING として上がった版)
- map 名が変わった (古い pin は使われずに残ります)

pin した map をそのまま使い、headend の `paths` に未対応の旧版へ戻す場合は、事前に `paths` を宣言する plugin をすべて登録解除してください。plugin ごとに `vinbero plugin cplane unregister --name <name>` を実行し、成功を確認してから `vinberod` を停止します。旧 data plane は主経路と予備経路を区別しないため、主経路が正常でも予備経路へトラフィックを送ることがあります。

### pin した map の作り直し

誤って capacity を変更した場合は、まず元の値に戻してください。map を作り直すと転送が中断します。また、pin していた SID・headend・owner・SR Policy・ECMP group などの制御状態もすべて失われます。作業時間を確保してトラフィックを迂回させ、再投入する entry と plugin の宣言を準備してから次の手順を実行してください。

1. 対象インスタンスの設定ファイルで元の値を控えたうえ、`settings.graceful_restart.enabled` と `settings.graceful_restart.long_lived.enabled` を両方とも `false` に変更します。long-lived だけ有効だと link 取り外し前の設定検査で止まります。`settings.pin_maps.path` は前回と同じ値のままにします。
2. 自動再起動を無効化し、対象インスタンスが稼働中であれば停止します。稼働中だと別プロセスが lock を取れず link を外せません。`<settings.pin_maps.path>/links/` 内の XDP・TCX pin ごとに `bpftool link show pinned <path>` で前回の link ID を控えてから、変更後の設定で `vinberod` を一度起動します。pin 互換性検査より前に前回の XDP・TCX link を外す処理が実行され、link が外れると旧プログラムによる転送が止まります。その後 pin 不一致で起動に失敗しても問題ありません。
3. `<settings.pin_maps.path>/links/` に前回の `xdp_*` と `tcx_*` の pin が残っていないこと、および `bpftool link show` に前回の link がないことを確認します。ログに link 取り外しや前世代解放の失敗がないかも確認してください。異常がある場合はディレクトリを削除せず原因を取り除いてください。起動失敗だけでは link が外れた保証になりません。
4. 自動再起動を無効にしたまま、一時起動した `vinberod` を停止します。graceful restart 無効でも BUM 用 map を pin することがあります。停止時ログに解放失敗がないこと、`links/progs/<id>/bum_flood_map` の pin が残っていないことを確認してください。異常や残留 pin がある場合は、次回起動で掃除をやり直せるようディレクトリを残して作業を中断します。
5. `settings.pin_maps.path` がこのインスタンス専用であることを確認し、そのディレクトリだけを削除します。
6. 2 つの設定と自動再起動設定を元に戻し、運用設定で `vinberod` を起動します。RPC や `vinbero` で投入した entry と plugin 宣言を入れ直してください。BGP 由来の entry は session 確立後に経路を再受信すると戻ります。

### BD peer の index

`bd_peer_map` では index の範囲ごとに役割が決まっています。仕様は [bum_mode.md](bum_mode.md#flood-slot-と-bd-の-node-数) を参照してください。

- 0〜31: flood slot
- 32〜63: Ethernet Segment の peer
- 64〜127: RT2 などの unicast 専用 peer

key と value の構造は同一のため [互換条件](#pin-の互換条件) では旧配置との違いを検出できません。そこで起動時の XDP attach 前に次の処理を行います。

旧配置 (0〜7 を flood slot と RT2 peer が共有し、8〜39 に Ethernet Segment peer を配置) の pin も同じ手順で扱います。旧配置の Ethernet Segment peer は `HEADEND_FLAG_FLOOD_EXCLUDE` 付きの ECMP group を持ちます。flood slot に ECMP group を持つ peer を書く処理はほかにないため識別できます。

1. まず、BGP applier が書いた EVPN の FDB と peer を owner に基づいて削除します。BGP 有効起動では前回の `bgp.global.local_asn` が現在と異なる分も含めて消し、BGP 無効起動でも残存する BGP applier 所有の entry は ASN を問わず削除します。
   - 併せて、Ethernet Segment peer 範囲 (32〜63) から owner のない peer とそれを指す FDB を削除します。8〜31 では ECMP group を持つ peer だけを同じ規則で消し、ほかは flood slot の peer として残します。
   - 削除した peer を指していた学習済み MAC (owner がなく static でない remote FDB) も、後続の別 peer への誤転送を防ぐため BGP 無効起動を含め毎回削除します。
   - `graceful_restart` と BGP がともに有効な起動では、同一 ASN の applier entry を掃除まで残します。
     詳細は [graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry) を参照してください。
     ただし、owner のない Ethernet Segment peer は新旧どちらの配置でも起動時に削除します。
     旧配置の flood slot（8〜31）にある Ethernet Segment peer は、同一 ASN の applier のものも削除します。
     いずれも peer を指す FDB entry を先に削除します。
     残した peer を指す学習済み MAC は残し、存在しない peer を指すものだけを削除します。
2. 続いて、BGP の有無にかかわらず flood slot (0〜31) に ECMP group を持つ peer が残っていれば起動を拒否します。BGP applier 以外の owner を持つ peer や、BGP 無効起動でほかに BGP applier entry がない状態で残った owner なし peer は推測で削除しません。エラーには BD、index、group、owner が列挙されます。

```
the pinned bridge-domain maps hold Ethernet Segment peers in the flood [0, 32) range (1 in all): peer {bd 300, index 10} with ECMP group 81 (no owner). ...
```

owner のない peer は BGP を有効にして起動すれば手順 1 の規則で削除されます。それ以外の場合は [pin した map の作り直し](#pin-した-map-の作り直し) の手順に従ってください。operator の peer (`vinbero peer create`) と plugin の flood peer は、どの slot にあってもそのまま flood slot として使い続けられます。

flood slot の集合を持つ `bd_flood_slots_map` と `bum_slots_map` は pin しません。起動時に `bd_peer_map` と devmap の構成から作り直します。

### Aux index の allocator recovery

`pin_maps.enabled: true` の構成では、`pkg/bpf/maps.go::RecoverAuxIndices` が `aux_owner_map` (BPF ARRAY map、`sid_aux_map` と同じ keyspace、`pinnedControlMaps` の一員) を用いて aux index の所有状態を復元します。各 index には `builtin:v1` または `plugin:v1:<mapType>:<slot>` の owner タグが記録されます。

復元処理のフローは次のとおりです。

1. `aux_owner_map` を走査して owner を再構築します。SID に未 bind の独立 PluginAux も復元され、再起動を跨いで維持されます。
2. builtin action (`EndpointPluginBase` 未満) を持つ `sid_function_map` entry が参照する aux index に、`builtin` の owner タグが付いているかを検証します。1 つでも欠けている場合、または `aux_owner_map` を読み取れない場合は起動を拒否します。action から owner を推測して補完することはしません。

plugin 範囲の action を持つ entry は検証しません。cplane plugin の local SID は vinberod が aux を割り当てます。そのため、action だけではカスタム plugin の aux と区別できません。

plugin 範囲の entry が、タグのない index や他 entry も参照中の `builtin` index を指している場合があります。旧版で参照中 aux を解放した後の残留状態などが原因です。このような index は `reserved` 所有として復元します。空きへ戻すと別 SID へ再配布され、元の SID 削除時に aux が消えるおそれがあります。また、cplane plugin SID にそのまま引き継ぐと decap grant が別 SID と共有されてしまいます。

- plugin が再宣言した SID は新しい index で作り直し、drain 中の SID は grant を持たないまま peer 経路保持期間の終了後に外します。
- `reserved` の index は SID 削除、`vinbero plugin aux free`、`purge` のいずれでも解放されず、`aux_owner_map` にも書き込みません。起動ごとに entry から再計算し、参照 SID がすべて消えた後の初回起動で空きに戻ります。`builtin` タグ付きで参照が 1 件だけになった場合は `builtin` へ戻ります。
- `vinbero plugin aux list` では owner が `reserved` と表示されます。`reserved` 分だけ空きが減るため、`sid_function` の capacity に余裕がないノードでは RPC server 起動前に SID 作成失敗で起動できない場合があります。その場合は設定の SID を一時的に減らして (VRF binding を外すなど) 起動し、`reserved` を参照する plugin 範囲の SID を削除してから設定を戻してください。減らせる設定がない場合は [pin した map の作り直し](#pin-した-map-の作り直し) に従います。

owner タグの検証で起動を拒否した場合のエラーは次のとおりです。

```
initialize vinbero: pinned maps in /sys/fs/bpf/vinbero are not usable by this build: rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): aux_owner_map lacks the builtin owner tag of aux indices that SID entries refer to (3 entries)
```

このエラーは `aux_owner_map` の pin だけを手動削除した場合や owner タグが壊れた場合に発生します。この場合は [pin した map の作り直し](#pin-した-map-の作り直し) の手順に従ってください。`aux_owner_map` を持たない旧版の pin dir は、この確認より前に headend map の key サイズ不一致として [pin の互換条件](#pin-の互換条件) で拒否されます。

`pin_maps.enabled: false` の場合は毎回空の map から始まるため、owner も aux 参照 entry もない状態で起動します。owner タグ形式は `pkg/bpf/maps.go::AuxOwnerVersion` で管理しており、`ParseAuxOwnerTag` は旧形式 (`plugin:endpoint:32` / `builtin`) と v1 形式 (`plugin:v1:endpoint:32` / `builtin:v1`) の両方を受理します。

#### 独立 PluginAux は復元される (Phase 2)

`aux_owner_map` の pin により、`pin_maps.enabled: true` の構成では `vinbero plugin aux alloc` で払い出した SID 未 bind の独立 aux も、owner と使用状況を含めて再起動を跨いで保持されます。実装詳細は `pkg/bpf/maps.go::RecoverAuxIndices` を参照してください。

#### PluginUnregister は aux を解放しない (PluginAuxPurge で明示解放)

`PluginUnregister` は PROG_ARRAY slot と server の registry エントリを削除するだけで、その slot が所有していた aux index は自動解放しません。解放は operator が `PluginAuxPurge` で明示的に行います。purge する前に同じ slot へ plugin を登録し直すと前回の aux を引き継ぎます。この状態を検知すると、サーバは `plugin slot unregistered with live aux entries` の warning を出力します。

取り残された index を確認・解放するには次のコマンドを使います。

- `vinbero plugin aux list --map-type <mt> --slot <n> --match-slot`: 取り残された index を列挙します。
- `vinbero plugin aux purge --map-type <mt> --slot <n>`: 取り残された index をまとめて解放します。

SID が参照中の index は `free` でも `purge` でも解放できません。`vinbero plugin aux free` は参照元 SID の prefix を添えて `FailedPrecondition` を返します。`vinbero plugin aux purge` は参照中の index を残して他を解放し、残した index を応答の `in_use_indices` で通知します。対象 SID を削除してから再実行してください。残した index は元の slot 所有のまま残ります。同じ slot へ新しい plugin を登録すれば、新しい plugin がその aux を読み書きでき、該当 slot を action に持つ SID もそのまま動作します。

`PluginAuxPurge` は `sid_aux_map` のゼロ埋め、allocator slot 解放、`aux_owner_map` のクリアを 1 回の RPC でオンライン実行します。

## XDP program の attach

XDP と TC (TCX) の program は `bpf_link` で attach します。

- 既定 (`graceful_restart` 無効): link は pin しません。正常終了時は `Close()` (`pkg/vinbero/vinbero.go::Close`) で、異常終了 (OOM kill や SIGKILL など) 時は kernel が fd を閉じて外します。再起動時に `internal.devices` と state の device へ attach し直すため、停止から attach 完了までこのノードの転送は止まります。
- 別のプロセスが XDP を attach している場合は失敗するため、`ip link set dev <iface> xdp off` で外してから起動してください。
- `vinbero device attach` で実行時に attach した device は `state.json` の `devices` に記録され、次回起動で再 attach されます。interface が消えている entry は起動を止めずに破棄します。詳細は [device_attach.md](device_attach.md) を参照してください。

`settings.graceful_restart.enabled` が有効な場合は、link を `<pin_maps.path>/links/` に `xdp_<ifindex>_<mode>` と `tcx_<ifindex>` として pin します。daemon が停止または crash しても link は attach されたまま残り、前回のプロセスがロードした map で転送を継続します。

- tail call の table (`PROG_ARRAY`) も、プロセス終了時に kernel が中身を空にしないよう、ロードごとに `links/progs/<XDP entry program id>/` へ pin します。pin できない場合はそのロードで link も pin せず、`graceful restart: the data plane detaches when vinberod stops` を警告します。xdp モードの BUM では `pin_maps.enabled: true` のみでも同じ場所へ `bum_flood_map` を pin します。要件は [bum_mode.md](bum_mode.md#要件と制約) を参照してください。`pin_maps.enabled: true` では `esi_map` と `esi_peer_map` も併せて pin します。仕組みは [Ethernet Segment](#ethernet-segment) を参照してください。
- 次回起動時は、ifindex と XDP mode が一致する pin を引き継ぎます。この時点では旧プログラムが稼働したままです。ifindex や mode が異なる pin は外してから attach し直すため、該当 device のみ短時間停止します。pin を読めない場合は重複 attach を防ぐためその device の attach を失敗させ、引き継いだ XDP link は旧プログラムのまま残します。pin を消せば attach し直せます。
- 各 device の XDP と TCX の link は、両方 pin するかどちらも pin しないかの二択です。attach と pin は TCX、XDP の順に行い、TCX を pin できた場合だけ XDP も pin します。2 つの pin の間で停止した場合は TCX だけ残り、次回起動まで kernel が転送します。次回起動で TCX を引き継ぎ、XDP を即座に attach して pin します。引き継いだ TCX の隣へ新規 XDP を attach する際は、先に TCX のプログラムを自プログラムへ差し替えます。差し替え失敗時は外して再 attach します。
- 起動の最後 (BGP runtime、plugin、exporter の起動後、RPC server 起動前) に、引き継いだ link のプログラムを `bpf_link_update` で TC、XDP の順に atomic に差し替えます。新 XDP が metadata で渡すパケットを旧 TC が読めない場合があるためです。この時点で `ingress_vrf_map` や policy など非 pin map は書き込み済みであり、`esi_map` と `esi_peer_map` は前回の DF と member を保持したまま転送を続けます。詳細は [Ethernet Segment](#ethernet-segment) を参照してください。`ecmp_live_map` は prober の判定が揃うまで (既定は interval × multiplier の 300 ms) 全 path を live とみなします。差し替えに失敗した link は外して再 attach します。
- state の device を再 attach した後、どの device にも引き継がれなかった pin (config や state から外れた device、一時失敗を含む再 attach 失敗 device) は外します。`DeviceDetach` や interface 消滅時にも pin を外します。
- BUM コピー用の copy device (`vinbero-bum`、[fdb_vrf.md](fdb_vrf.md#bum転送)) の TCX link も `tcx_<ifindex>` に pin して引き継ぎ、停止時も削除しません。他 device より先に差し替えます。`TakeOverPrograms` より前に新規または mode 変更 device の TC が動く場合も先行して差し替えます。copy device の link を pin できない場合は copy device を使わず入力ポートへ戻します。新プロセスが copy device を使わない場合も、旧 device プログラムが clone し続けるため、名前と alias で探した旧 copy device link を `TakeOverPrograms` まで残します。
- 差し替え後、前世代の `links/progs/` pin を外します。`bum_flood_map` は flood devmap と egress program の循環参照を切るため、空にしてから外します。未使用の `links/progs/` pin や、`graceful_restart` 無効起動時の残留 pin も起動時に掃除します。
- 差し替え完了まで、旧プログラムの stats と FDB 学習イベントは旧 map に入って破棄されます。登録済み XDP plugin は起動初期に新 `PROG_ARRAY` へ再ロードするため、差し替え前後で slot は空になりません。詳細は [Plugin 登録](#plugin-登録) を参照してください。
- daemon を再起動せずに link だけを外したい場合は、[pin した map の作り直し](#pin-した-map-の作り直し) の手順 1〜4 を実行し、制御 map は残したまま設定を元に戻してください。`links/` を手動削除すると xdp モード BUM の `bum_flood_map` が空にならず、ホスト再起動まで map とプログラムが残留します。詳細は [bum_mode.md](bum_mode.md#要件と制約) を参照してください。`pin_maps.path` を変更する際も、事前に旧パスで同じ手順を実行してください。

## controller に割り当てた XDP program の map

daemon の再起動後も XDP program の map を維持するには `pin_maps.enabled: true` を有効にします。pin 名で slot、map、controller、および map の構造を識別します。map 権限を付与した登録には manifest version 8 以上が必要です。store は登録内容に応じて必要な最新 version を使用します。再起動後も宣言の逆順に entry を削除できるよう、`xdp-plugins/<controller>.map-order` に map 順と quota を記録します。書き込んだ entry 自体は kernel の map のみに残ります。pin しない場合は controller が入力から再構築します。

graceful restart 中の挙動は次のとおりです。

- host は既存の key と値を保留し、新しい key だけを即座に追加します。保留中の key への変更は控えます。
- 再起動判定後に開始した replay が完了してその map の宣言が届くか、判定から 5 秒経過するか、いずれか早い時点で保留を解除します。controller を差し替えても保留は引き継ぎます。
- 権限の取り消し時や STRICT モードで入力を失った場合は、保留中の entry も削除します。
- 引継ぎや再起動の間は旧 entry が残るため、書き込み件数が一時的に新宣言の quota を超えることがあります。この間に再起動しても保留は継続しますが、quota 引き下げにより収まらなくなった場合は保留を解除します。
- graceful restart が無効の場合は、map ごとの初回宣言で即座に entry を入れ替え、宣言が届かない map の entry は引継ぎ期限で削除します。

`pin_maps.enabled: false` で起動に成功すると、controller の古い map の pin を削除します。`MAP` 非対応の旧版へ戻す場合は、現行 daemon が entry と pin を削除できるうちに controller の登録を解除してください。旧版は権限を復元できず別 map でプログラムをロードするため、pin が残っていると再び新版へ上げた際に古い値を読み込むおそれがあります。

## plugin の SR Policy candidate

SR Policy 権限を付与した登録には manifest version 5 以上、probe 宛先を許可した登録には version 6 以上が必要です。store は登録内容に応じて必要な最新 version を使用します。host は設定済み candidate が変わるたびに、segment list と preference、owner の distinguisher を `<name>.srpolicy` に保存します。GR では peer 接続前に復元し、通常起動では新しい宣言を使います。

- graceful restart 中に書き込みが失敗しても、保留解除または権限取り消しまで有効な candidate は保存したままにします。
- quota 引き下げで収まらなくなった集合、形式不正な集合、scope 外の集合は復元を見送って plugin を起動し、新しい集合の宣言を待ちます。
- graceful restart では古い `policy_id` の掃除前に有効な candidate を SR Policy table へ戻し、復元した key の変更は再起動判定後の replay で完全な宣言が届くか、判定から 5 秒経過するまで保留します。
- table と保存集合の両方に空きがあれば新規 key を即座に追加できます。保存集合の上限は plugin ごとに 1,024 件 (復元時の書き込み待ち key を含む) で、上限に達すると空きができるまで待機します。
- 新旧 key が並存する間は一時的に plugin ごとの quota を超えることがあり、この間に再起動しても同じ quota であれば新旧ともに復元できます。再登録しても新しい scope 内の key は保留を引き継ぎます。
- 権限の取り消しや登録解除では即座に candidate を撤去し、失敗時はエラーを返します。


## Plugin 登録

`vinbero plugin register` で登録したカスタム BPF plugin は、PROG_ARRAY (`sid_endpoint_progs`、`headend_v4_progs`、`headend_v6_progs`、`headend_l2_progs`) の slot に入ります。PROG_ARRAY はロードごとに作り直すため、新しい daemon の slot は空から始まります。次プロセスへ引き継ぐ形では pin せず、`graceful_restart` でロードごとに pin するのは残留する旧プログラムのためです。

- 登録が成功すると、map の種類、slot、プログラム名、ELF、sha256 を state file と同じ directory の `xdp-plugins/<map の種類>-<slot>.json` (`pkg/server/plugin_record.go`) に記録します。同じ slot へ再登録すると上書きされ、`plugin unregister` で削除されます。
- 起動のたびに、記録した ELF を RPC 登録と同じ経路 (検証、定数、共有 map の結び付け) で同じ slot へ再ロードします。実行位置は device attach、cplane plugin 復元、`graceful_restart` の差し替えより前であり、`graceful_restart` 無効時も同じです。
- 再起動前と同一プログラムかの判定は slot 番号と sha256 で行い、kernel の program ID は毎回変わります。
- 記録の読み込み失敗、sha256 不一致、ロード失敗 (kernel 更新による verifier 拒否など) が起きた場合は warning を出してその slot を空のままにします。記録は残るため次回起動で再試行され、不要な記録は `plugin unregister` で削除できます。slot が空のため `NOT_FOUND` を返しますが記録は消えます。
- 次の起動が slot へロードするプログラムは、登録 RPC が返った時点でその slot にあったものか、何もない状態のどちらかです。これを保証するため記録は 2 段階で書き込みます。slot 更新前に未完了印を付けて記録し、更新後に完了へ書き換えます。起動時は完了済み記録だけをロードし、未完了記録は error を出して slot を空にします。不要な記録は `plugin unregister` で削除できます。
- 記録を書く前に、kernel を使わずにできる検査 (要求内容、slot 範囲、ELF 読み込み、plugin 検査、定数) を済ませます。壊れた ELF の登録は記録に触れず invalid argument で拒否します。
- 未完了記録の書き込み後に失敗した場合 (記録の fsync、ロード、slot 更新、または slot 更新前の panic) は前の記録を書き戻します。slot 更新開始後の panic や書き戻し失敗では未完了記録が残り、次回起動では空 slot になります。完了への書き換えに失敗した場合はプログラムが slot に入ったまま RPC がエラーを返し、rename 失敗時は次回空 slot、rename 後の directory fsync 失敗時はディスク上の完了記録の有無に応じてロードまたは空 slot になります。
- cplane plugin が復元できなくても XDP plugin は再ロードします。ただし cplane plugin が SID を再宣言するまで未確認のままのため、該当 SID を使う VRF の経路は広報せず、decap grant も書かないため DecapVRF の SID では plugin から End.DT への受け渡しが落ちます。
- plugin が持つ map のうち controller に割り当てていないもの (counter など) は、再ロードのたびに空から始まります。独立 aux の扱いは [plugin-sdk.md](plugin-sdk.md) を参照してください。

## Stats 値

- `stats_map` と `slot_stats_*` は `PERCPU_ARRAY` の in-memory map です。
- daemon を再起動すると、`vinbero stats reset` や `stats slot reset` と同様にカウンタがリセットされます。
- 長期的な集計は Prometheus などの外部 metrics 基盤へエクスポートして保持する設計です。

## 一括削除 (`vinbero ... flush`)

`pin_maps.enabled: true` で運用していると、エントリをまとめて消去したい場面があります。次の 7 コマンドには `flush` サブコマンドがあり、`--yes` フラグを必須としてエントリを一括削除できます。`--yes=false` や `--yes false --bd-id 100` のような余分な引数がある場合は何も削除せずエラー終了します。`vrf` など他のコマンドにはありません。また、`hl2` と `vt` (owner 記録がない map) 以外の flush は BGP や plugin が書いたエントリを残します。

```bash
vinbero sid flush --yes              # SID function + aux
vinbero hv4 flush --yes --all-vrfs   # L3 Headend v4 (--all-vrfs を省略すると global VRF だけ)
vinbero hv6 flush --yes --all-vrfs   # L3 Headend v6 (同上)
vinbero hl2 flush --yes              # L2 Headend
vinbero peer flush --yes --bd-id 100 # 部分フラッシュ (BD 単位)
vinbero fdb flush --yes --keep-static # 動的学習だけ消す
vinbero vt flush --yes --table-id 5  # 部分フラッシュ (table 単位)
```

flush はサーバ側で `sid_function_map` などを走査し、1 件ずつ削除と aux 解放を行います。`pin_maps.enabled: true` では削除結果が kernel map へ即反映されるため、消したエントリは pin した map から戻りません。ただし動的学習の FDB は、Linux bridge に MAC が残っていれば次回起動時に再学習されることがあります。`rm -rf` で pin dir を消す代わりに、schema を維持したまま state だけをクリアしたいときに利用できます。

### `BPF_F_RDONLY_PROG` への移行

control plane だけが書き込む map は `BPF_F_RDONLY_PROG` 付きで作成します。詳細は [plugin-sdk.md](plugin-sdk.md#kernel-が拒否する-ro-map) を参照してください。この flag がなかった旧ビルドが pin した map は flags が異なるため本来は引き継げません。そこで `vinberod` はロード前に制御 map の差分を確認し、この flag の追加だけが差分である map が 1 つでもあれば、pin されている制御 map をすべて作り直します。現行ビルドの flag で新しい map を作成して entry を複製し、古い pin 名へ rename で置き換えます。途中で停止しても map ごとに新旧どちらかの pin が残り、次回起動で再度作り直します。作り直した map 名は `recreated maps an earlier build pinned with BPF_F_RDONLY_PROG` としてログに出力されます。[owner map の拡張](#pin-の互換条件) を試みた後も flag 以外の差分が残る場合は移行せず、通常の不一致として扱います。

差分がある map だけでなく全制御 map を一括で作り直すのは、`graceful_restart` での更新を安全に行うためです。前回のプログラムは起動終了の差し替えまで旧 map 群で転送を続け、差し替え時点から新 map 群へ切り替わります。詳細は [XDP program の attach](#xdp-program-の-attach) を参照してください。データプレーンは peer と owner (`bd_peer_map` と `bd_peer_owner_map`) や FDB と peer のように複数 map を組で参照します。一部だけを作り直すと、旧プログラムが新旧混在の不整合な map を読んでしまいます。旧 map 群へ書き込まれるのは旧プログラムによる FDB 学習だけです。差し替えまでに学習された MAC は差し替え後に再学習し、それまでは unknown unicast として flood します。差し替えまでに新プロセスが書いた変更は、差し替え時点で転送へ反映されます。

flag のない旧ビルドへ戻すと、旧ビルドはこの flag 付きの pin を不一致として拒否します。移行直後の初回起動が verifier エラーなどで失敗した場合も含め、[pin した map の作り直し](#pin-した-map-の作り直し) の手順に従い、最後の起動で旧ビルドを使ってください。

## graceful restart

`settings.graceful_restart.enabled` (`pin_maps.enabled: true` が必要) を有効にすると、BGP で学習した経路の転送を再起動中も継続できます。考え方は BGP Graceful Restart (RFC 4724) の restarting speaker と同じです。BGP 側の詳細は [srv6_bgp.md](srv6_bgp.md#graceful-restart) を参照してください。

- data plane: XDP / TC の link を pin できれば、停止や crash の後も旧プログラムが旧 map で転送を続けます。次の daemon が link を引き継ぎ、起動完了後に自プログラムへ差し替えます。詳細は [XDP program の attach](#xdp-program-の-attach) を参照してください。
- 停止時: auto-advertise 経路と EVPN の RT2 / RT3 / Ethernet Segment 経路を withdraw せず、End.DT4 / DT6 / DT2 / DT2M の SID と BGP 由来の kernel 経路 (`ipv4_unicast` と `ipv6_unicast`) も削除しません。session は NOTIFICATION を送らず閉じるため、対向は経路を stale として保持します。SIGKILL などの crash でも同様です。ただし GR を合意していない対向は切断時に経路を消すことがあります。
  通常の graceful restart で復旧した session が再び切れると、接続の衝突がなくても、helper は最初の切断から stale のままの経路を消します。
  link を pin していても、Restart Time が過ぎる前に転送が止まることがあります。
  もう一度再起動する前に、各 peer が必要な経路を受け直したか確認してください。
  対向の Vinbero で、再起動する node のアドレスを指定して `vinbero --json bgp peer get --neighbor <address>` を実行し、[stale な path がなくなってから family ごとに確認します](srv6_bgp.md#graceful-restart)。
- 起動時: `--bgp-enabled` の起動では、前回の BGP applier が書いた VPN trigger・ECMP group、BGP kernel 経路、EVPN の FDB・peer・segment ECMP group を消さずに前回の状態として記憶します。ただし `bgp.global.local_asn` を変更した場合は前回 ASN の entry を削除します。詳細は [vrf.md](vrf.md#起動時の-bgp-の-entry-の削除) を参照してください。auto-advertise は記録の VRF 名・device・behavior が一致する End.DT4 / DT6 SID を、EVPN auto-advertise は bridge domain と bridge device が一致する End.DT2 / DT2M SID を引き継ぎます。詳細は [auto-advertise の service SID](#auto-advertise-の-service-sid) を参照してください。前回 SID の function は locator 登録直後に予約するため、plugin などへ誤って割り当てられません。locator が消えた SID は予約・引き継ぎせず掃除で消します。device 不一致で削除した SID は起動が途中失敗しても戻らず、残った SID は次回起動で処理します。
- 前回の状態の掃除: 設定および復元した静的 neighbor (`admin_down: true` と動的 neighbor は対象外) から、その neighbor に設定した GR 対象 family の End-of-RIB がすべて届くか、起動完了 (neighbor 追加と auto-advertise SID 引き継ぎ完了) から `restart_time_sec` が経過すると、再受信しなかった前回の状態を削除します。アドレス解決不能な peer があると期限まで待つことがあります。
  - 削除順は trigger、ECMP group、未引き継ぎ SID (`auto_advertise` 無効化時を含む) です。再受信したのに kernel へ書き込めなかった `ipv4_unicast` または `ipv6_unicast` の経路は前回経路を残します。
  - 起動時の kernel 経路読み込みでは他プロセスによる変更で取りこぼしが起き得るため、掃除では main table の一覧を取り直して前回の BGP 経路を探します。再受信・書き込み済み・書き直し待ち・撤去待ち・試行済みの prefix を除いて削除し、なくなるまで最大 5 回再取得します。kernel が中断印を付けた dump は 1 取得につき最大 5 回、合計最大 25 回やり直します。
  - 再受信経路の書き込みや、掃除で消せなかった kernel 経路・VPN trigger・ECMP group の撤去は [書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行) でやり直します。trigger を消せない間は対応する group を特定できないため前回の group をすべて残し、trigger 削除後に消します。ただし再受信済み prefix の新しい group が収まらない場合は前回 group を残す理由にせず、全経路 withdraw 後に trigger 未削除の場合だけ残します。途中で他 owner (RPC など) へ移った entry には触れません。
  - 掃除完了時に `graceful restart: removed the forwarding state of the earlier run that BGP did not deliver again` をログ出力し、`after` に BGP 起動からの経過時間を出します。EVPN 部分は [graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry) を参照してください。
- 消せなかった SID: 掃除で消せなかった前回 SID は消せるまで残り、前回の device へ decap し続けます。その device が別 VRF のものになっても同じです。掃除ログの `service_sids_pending` に残数が記録され、1 秒から倍増して最大 1 分間隔で再試行しながら `earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying` (`pending`、`retry_in` 付き) を警告出力します。全件削除すると `removed the earlier-run SIDs left by the sweep` を出して終了します。途中で別 entry へ置き換わった SID は対象から外し、daemon 停止時は pin に残して次回起動へ引き継ぎます。
- 転送状態保持の通知: pin dir に前回の map が残っていた場合だけ、Capability の Restart State bit と Forwarding State bit で転送状態保持を対向へ伝えます。ホスト再起動後など pin dir が空のときは伝えません。

作り手ごとに、`graceful_restart` で再起動を越えて残る状態は次のとおりです。

| 作り手 | 残るもの | 再起動の後 |
|---|---|---|
| data plane の program (XDP / TC) | link を pin できれば、前回の program が前回の map で転送を続ける | 引き継いで、起動の最後に自分の program に差し替える |
| BGP で受けた経路 (VPNv4 / VPNv6 / IPv4 unicast / IPv6 unicast) | headend の trigger と ECMP group、kernel の経路 | 受け直したものは書き直し、受け直さなかったものは掃除で消す |
| BGP で受けた経路 (EVPN) | FDB entry、bridge domain の peer、segment の ECMP group | 受け直したものは同じ場所に書き直し、peer の index も変えない。受け直さなかったものは掃除で消す ([graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry)) |
| BGP で受けた経路 (MUP / SR Policy) | MUP の downlink と uplink、SR Policy の entry | 掃除で MUP セッションと SR Policy の転送先・参照を確認する。同キー・同 owner で同 VRF・SID 解決可のセッションを再受信した場合は entry を残し (書き込みや gate 更新失敗、source locator 不在時も同様)、引継ぎ再試行と uplink gate 保持を行う。withdraw、SID 解決不可、別 VRF 移動、LLGR stale 後の置換時に削除する。map 一覧取得失敗時は再試行のたびに再取得し、後から見つかった entry にも同規則を適用する |
| auto-advertise | 相手の経路 (stale)、End.DT4 / DT6 の SID | 同じ SID で VRF table の prefix を広告し直す。neighbor 追加前に最大 5 秒待つため通常は自 node の End-of-RIB より先に届く。消えた prefix は End-of-RIB で相手が削除する |
| EVPN auto-advertise | 相手の経路 (stale)、End.DT2 / DT2M の SID | 有効な bridge domain は SID を引き継ぎ、RT3・bridge FDB の MAC の RT2・復元した Ethernet Segment を neighbor 追加前に広告し直す。消えた MAC は End-of-RIB で相手が削除する |
| operator の RPC の entry (`sid`、`hv4` / `hv6`、`peer`、`fdb` など) | pin した map の entry (`pin_maps.enabled: true` で残り、`graceful_restart` には依存しない) | そのまま |
| operator の BGP 広告 (`bgp advertise-*`)・MUP (`mup create`)・local SR Policy (`sr-policy`) | `state.json`、および GR 対象 family では相手の経路 (stale) | neighbor 追加前に `state.json` から再登録・再広告する。GR 対象 family は自 node の End-of-RIB より前に更新され、それ以外は session 確立後に再広告する |
| cplane plugin | 登録 (cplane store、`settings.cplane_plugins.enabled` かつ `--bgp-enabled`)、pin した map の entry | neighbor 追加前に復元し、最初の宣言を最大 5 秒待つ。[SID の復元条件](#永続化層-statejson) に合う local SID を引き継ぎ、未宣言 SID は保留後に消す。input policy のない plugin の scope 内 headend は同期決定後の replay 完了か 5 秒まで転送を続ける ([plugin の再起動](cplane-plugin.md#daemon-の再起動と復元した-group))。委譲された BD の EVPN entry は掃除まで残す ([graceful restart での EVPN の entry](#graceful-restart-での-evpn-の-entry)) |
| XDP plugin | 登録の記録 | 起動初期 (device attach、cplane plugin 復元、差し替えより前) に記録した ELF を同じ slot へ再ロードする。controller 割り当ての pin 済み map は引き継ぎ、未割り当て map は空から始まる |

BGP neighbor 追加前の宣言待機時間と、同期決定後に headend を保持する時間は別です。引き継がれなかったキー付き headend は、再起動判定後の replay による最初の完全な宣言が届くか、保留期限が来るまで旧宛先へ転送し続けることがあります。保留期限は判定から 5 秒ですが、`keep` または `remove` で `stale_seconds` がそれより長ければ `stale_seconds` を使います。graceful restart が無効の場合、input policy を持たない plugin の最初の宣言で pin 済み headend が即座に消えることがあります。

対象外となるケースや制約は次のとおりです。

- MUP の uplink は、復元した plugin が経路を受け取る前に宣言し直すと消えることがあります。
- 停止中に binding を変更した場合、前回の entry は掃除まで (最大 `restart_time_sec`) 旧 binding のまま転送します。
- 掃除完了までは前回と今回の ECMP group が `ecmp_group_map` に共存するため、`settings.entries.ecmp_group.capacity` に両方の余裕が必要です。不足して新 group を書けない prefix は掃除まで旧 trigger と旧 group で転送し、掃除で旧 group が消えた直後に [書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行) で新 group を書き込みます。書き込み完了までは旧 trigger の単一 SID で転送します。
- SR Policy が ID を引き継いでも転送先を登録できなかった場合は、掃除で `sr_policy_map` の entry を消します。引き継がなかった ID に限り、掃除後も前回の VPN trigger や ECMP group が残っている間 (撤去失敗や新 trigger 書き込み待ち) は参照中の entry を残して ID を再利用しません。参照が減った際に再確認し、掃除後の新 policy には新しい ID を採番します。再受信しなかった policy の entry は今回の経路が指していても掃除で消し、参照元を読めなかった場合は全 entry を残して再試行で読み直します。

### graceful restart での EVPN の entry

data plane では remote MAC 宛てのフレームを `fdb_map` で引き、参照先の `bd_peer_map` の index が持つ SID list で転送します。BUM フレームは flood 用 peer へ送ります。`graceful_restart` を有効にして `--bgp-enabled` で起動するとこれらを保持し、停止中も経路再受信中も転送を継続します。

BGP applier が書いた entry は次のように扱います。

- applier 所有の FDB entry、bridge domain の peer、segment の ECMP group は起動時に消さず前回の状態として記憶します。起動時に FDB か peer を読めなかった場合は 3 つとも記憶せず error を出し、この回の掃除では消しません。次回起動で記憶し直します。
- 再受信した経路は同じ場所へ上書きします。RT2 は前回の FDB entry を上書きし、peer は End.DT2U の SID が同じ前回の peer を同じ index のまま引き継ぐため、同じ index を指す他の未再受信 FDB entry も転送を続けられます。RT3 も同じ End.DT2M SID の flood peer を引き継ぎ、複数 member の segment も同じ ESI の peer を同じ index のまま新 ECMP group へ書き直します。旧 group は掃除で削除します。停止中に別 PE へ移った MAC は新 RT2 到着時に書き換わり、それまでは旧 PE へ転送します。
- 掃除では、未再受信の entry を FDB entry、bridge domain peer、segment ECMP group の順に削除します。消せなかった FDB が指す peer は残します。peer の背後で data plane が学習した MAC は、その index を別 peer へ渡す前に peer と一緒に削除します。この MAC を消せない間は空き index へ unicast peer を書かず再試行で MAC 削除を優先します。flood peer と segment peer は通常どおり書き込み、graceful restart 無効時の withdraw でも同じです。削除数は掃除ログの `evpn_fdb` (学習済み MAC を含む)、`evpn_peers`、`evpn_groups` に出ます。
- 掃除前に今回の経路が引き継いだ peer が withdraw や置換されても、未再受信の前回 FDB が指している間は残し、再引き継ぎまたは掃除で処理します。前回 peer を引き継いだ segment が掃除前に解消した場合は、それを指す前回 FDB を peer ごと削除します。
- IRB 設定済みの bridge domain で RT2 MAC+IP 経路から bridge device へ書いた `permanent` かつ `extern_learn` の neighbour entry も再起動を跨いで残し、掃除で FDB entry より先に削除して掃除ログの `svi_neighbors` へ出力します。IRB のない bridge や、graceful restart 無効・BGP 無効の起動では、全 VRF の bridge で前回 entry を起動時に削除します。BGP 有効時は session 開始前に実行し、`removed the SVI neighbours an earlier run installed for remote RT2 MAC+IP routes` をログへ出力します。他者が書いた `permanent` かつ `extern_learn` も消すことがありますが、`extern_learn` のない手動 `permanent` や FRR などの `noarp` は掃除対象外です。ただし ARP / ND 抑制時は同じ SVI・IP の entry を選択した RT2 の MAC (LLGR 非 stale 優先、同条件なら後着優先) で上書きすることがあります。消せなかった entry は warning に出し、次回起動で再試行します。
- `legacy` のローカル Ethernet Segment では、最初の EVPN End-of-RIB か掃除まで `esi_map` と `esi_peer_map` の前回候補へ受信 RT4 を加えて維持し、その後受信 RT4 から選び直します。詳細は [Ethernet Segment](#ethernet-segment) を参照してください。
- 前回の FDB entry を削除した後は、EVPN auto-advertise が有効な bridge ごとに TC では bridge の FDB、XDP では `fdb_map` からローカル MAC を読み直します。掃除、掃除再試行、segment 解消、plugin 前回 entry 削除、学習済み MAC 削除のいずれの後でも実行します。停止中にローカルポートへ移った MAC は一覧にあれば local entry として再広告し、XDP で消えた MAC は通信から再学習します。bridge FDB の読み込み失敗時は対象 bridge 全体を 1、2、4、8、16 秒後に再試行し、それでも失敗すれば warning を出して終了します。`fdb_map` 書き込み失敗は debug ログのみで再試行しません。
- 掃除で bridge domain peer を削除した後は EVPN 経路を replay し、index 不足で書けなかった経路や segment を反映します。
- RT2 を再受信したがまだ書き込めていない FDB entry は、すでに同じ peer を指していれば peer ごと残し ([書き込みに失敗したときの再試行](srv6_bgp.md#書き込みに失敗したときの再試行) を参照)、MAC 移動で別 peer を指していて新 peer を掃除までに書けなかった場合は旧 entry を掃除で削除します。掃除で消せなかった entry も再試行で消し直し、他 owner へ移った entry には触れません。
- 起動時に owner のない Ethernet Segment peer や旧配置の Ethernet Segment peer を参照元の FDB entry とともに削除すると、`removed obsolete Ethernet Segment peers and FDB entries before graceful restart` を log に出します（[BD peer の index](#bd-peer-の-index) を参照）。

cplane plugin が書いた entry (`PluginEvpnForward`) の扱いは次のとおりです。

- plugin 復元時は、input policy がその plugin へ委譲している bridge domain の FDB entry と peer だけを残し、他 bridge domain のものと MUP uplink は削除します。
- 宣言した MAC は同じ場所へ上書きし、成功時点で引き取り済みとします。内容が同じ peer は同じ index に書き、SID list を変えた peer は未宣言の旧 FDB が旧 peer を指している間は別 index に書きます。宣言から外れた peer も旧 FDB の参照がある間は残し (今回書いた MAC は外します)、掃除までは未宣言の前回 entry を消しません。
- 掃除後に plugin へ入力を replay し、最初の完全な宣言で未引き取りの前回 entry を削除します。replay の結果にかかわらず、掃除から 5 秒または `stale_seconds` (T_stale) の長いほうが経過すると削除します。未書き込みの前回 FDB や未引き取りの前回 peer もこの時点で削除します。これは [復元した group](cplane-plugin.md#daemon-の再起動と復元した-group) と同じ規則です。

EVPN と plugin local SID の graceful restart には次の限界があります。

- plugin は前回 entry が消えるまで新旧両方を保持するため、一時的に `quotas.max_headend_entries` を超えることがあります。
- entry を引き継げるのは書いた owner だけです。停止中に経路が applier と plugin の間で移った MAC は、掃除後に新しい owner が書き込みます。
- 再受信経路が書き込み失敗以外の理由 (source locator 未登録など) で掃除時点でも待機中の場合、前回 entry は掃除で消え、書き込めるようになった時点で戻ります。
- 掃除は `bgp.dynamic_neighbors` の neighbor を待たないため、掃除後に届いた経路の前回 entry は一度消えてから書き直されます。
- 停止中にローカルポートへ移った MAC は、通常稼働時と同様に、前回 PE が RT2 を送り直している間は remote entry のままです。
- EVPN End-of-RIB を送らない対向がいると掃除は `restart_time_sec` まで待ちます。EVPN graceful restart を交換しない対向は切断時点でこのノードの EVPN 経路を消すため、再受信までフレームが止まります。
- 再起動後の初回宣言で aux または slot を変えた plugin local SID は削除後に作り直すため一時中断します。locator、引数長、`csid_flavor`、decap VRF の変更は [SID の復元条件](#永続化層-statejson) に従い、記録と一致しなくなった古い entry は即座に消します。詳細は [cplane-plugin.md](cplane-plugin.md#data-plane-境界と-aux) を参照してください。
- input policy を持つ plugin は key 付き group 宣言の有無にかかわらず scope 内の local SID を残して引き継ぎます。広告は登録時に消すため、SID を使う経路は replay 後の宣言で戻ります。詳細は [cplane-plugin.md](cplane-plugin.md#local-sid-と-daemon-再起動) を参照してください。
- plugin の初回宣言が 5 秒に間に合わないと、その SID を使う VRF 経路は自ノードの End-of-RIB より後に BGP へ入り、対向はその間経路を消します。
- XDP plugin の再ロードに失敗した slot は、RPC server の起動と差し替えを終えて再登録するまで空のままです。XDP はその slot を選んだ L2 headend と IRB のパケットを `SLOT_EMPTY_DROP` で破棄します。SID と global VRF の L3 headend では、受信 port の FIB で転送先が決まるパケットだけをこのカウンタに数えます。転送しない場合、SID 宛てのパケットは headend の検索に進み、L3 headend のパケットは kernel へ渡します。IRB 以外の tenant VRF の L3 headend では、経路を調べずに kernel へ渡します。該当 SID を使う VRF 経路は広報しません。
- controller へ割り当てていない XDP plugin の map (counter など) は再起動で空から始まります。

対向にも経路を消させて完全に停止したい場合は、`graceful_restart.enabled` と `graceful_restart.long_lived.enabled` を両方 `false` にして再起動してから停止してください。

## バージョン変更手順

一時的に起動する場合も、元の起動オプション (`vinberod --bgp-enabled -c vinbero.yml` など) をそのまま引き継いでください。`--bgp-enabled` を省くと BGP peer と control-plane plugin を復元せず、GR が有効でも ASN を問わず前回の BGP entry が消えることがあります。

### 新しい版に更新する

1. 更新先の版で [pin の互換条件](#pin-の互換条件) を確認します。[pin した map の作り直し](#pin-した-map-の作り直し) が必要な場合は転送停止の作業時間を確保します。REPLACE-CSID を使う場合は [service SID の prefix の移行](#auto-advertise-の-service-sid) も確認してください。更新先で BGP path の codec が変わる場合は、[control plane plugin を先にビルドします](cplane-plugin.md#codec-が異なる版への更新)。
2. `vinberod` を停止し、状態ファイルと 2 つの plugin ディレクトリのうち存在するものを別ディレクトリへバックアップします。以下はデフォルトパスを使う例なので、環境に合わせて調整してください。

   ```bash
   cd /var/lib/vinbero || exit 1
   mkdir before-upgrade || exit 1
   for item in state.json cplane-plugins xdp-plugins; do
       if [ -e "$item" ]; then cp -a "$item" before-upgrade/ || exit 1; fi
   done
   cd - || exit 1
   ```

3. 新しい版に入れ替え、元の起動オプションで起動します。GR が有効で pin に互換性があれば、差し替えまで旧プログラムで転送を継続できます。[graceful restart の例](../../../examples/graceful-restart/README.ja.md) では `GRST_UPGRADE_FROM` に更新前バイナリを指定します。
4. 起動時の警告と `vinbero sid list` を確認し、`vinbero plugin cplane stats` に復元失敗がないか、`vinbero plugin aux list` に想定外の `reserved` がないかを調べます。ELF が検査を通らず XDP slot が空になった場合は、必要に応じて新しいヘッダで再ビルドして元の `vinbero plugin register` で登録し直してください。最後に `vinbero stats show` で通信に応じたカウンタ増加を確認します。

### 戻す版で読めるか確認する

cplane store は登録内容に応じて必要な manifest version のうち最新を書き込みます。各機能に必要な version は次のとおりです。

- version 2: 基本登録
- version 3: input policy
- version 4: native plugin
- version 5: SR Policy
- version 6: probe の宛先
- version 7: ホストの観測または prefix の grant
- version 8: controller の map
- version 9: 公開 (`publish`) または `plugin:` の観測
- version 10: `--observe map:` による map 読み取り

旧版が知らない version の登録は復元されません。`vinbero plugin cplane stats` で確認し、必要であれば旧版で使える plugin を登録し直してください。

`state.json` は記録ごとに互換性を確認します。厳密に読み取る記録に未知の項目があると起動できないため、`service_sids` の `bd_id`、`runtime_bgp_peers` の `passive_set` / `ebgp_multihop_set` / `add_paths_receive_set`、`runtime_vrf_bindings` の `evpn_rt5`、MUP の `route_targets_from` の有無を確認してください。なお、`vrf_objects` の未知項目は次の保存時に警告なく消えることがあります。

### 旧版に戻す

1. 削除を始める前に、更新手順 2 と同じ要領で別保存先に現在の状態もバックアップし、元のオプションで現行版を起動します。現行版を動かしたまま [REPLACE-CSID の対象経路を撤回](#auto-advertise-の-service-sid) し、対向が古い経路を破棄して広い prefix が消えたことを確認します。uB6 未対応の版へ戻す場合は、`vinbero sid list` に出る `END_B6_ENCAPS_NEXT` と `END_B6_ENCAPS_REPLACE` の SID を 1 件ずつ `vinbero sid delete --trigger-prefix "$prefix"` で削除してください。
2. headend の `paths` 未対応の版で pin を再利用する場合は [`paths` を宣言する plugin の登録を解除](#pin-の互換条件) し、旧版が読めない XDP map grant を持つ controller も登録解除します。1 件ずつ `vinbero plugin cplane unregister --name "$name"` を実行して成功を確認してください。
3. version 1 しか読めない版へ戻す場合だけ、cplane store の `local-sids/state.json` を確認します。drain 中の SID がある場合や、引継ぎ後に `generation` または `high_generation` が 0 以外の記録が残っている場合は台帳が version 2 であり旧版が起動できません。現行版で後継 SID を含め該当名を削除し、必要なら所有 plugin を登録解除してください。drain 完了後も `cat /var/lib/vinbero/cplane-plugins/local-sids/state.json` で `version` が 1 であることを確認します。
4. 運用者が設定した SR Policy に `lists` があると未対応の旧版は `state.json` を読めず起動できないため、戻す前に 1 本だけの設定へ直してください。
5. 旧版で BGP path の codec が変わる場合は、daemon を止める前に [旧版向けの control plane plugin をビルド](cplane-plugin.md#codec-が異なる版への更新) しておき、手順 7 の起動後すぐに登録し直します。
6. `vinberod` を停止します。更新前のファイルを戻す場合は更新後の変更が失われるため、現在の device や plugin の状態と矛盾しないことを先に確認してください。デフォルトパスでは `cp -a /var/lib/vinbero/before-upgrade/state.json /var/lib/vinbero/state.json` で戻します。
7. [`BPF_F_RDONLY_PROG`](#bpf_f_rdonly_prog-への移行) などの違いで旧版が pin を拒否する場合は、[pin した map の作り直し](#pin-した-map-の作り直し) の手順に従い最後の起動で旧版を使います。それ以外は元のオプションで旧版を起動し、更新手順 4 と同じ確認を行ってください。

## 再起動のチェックリスト

schema 変更などで pin に互換性がない場合は、[pin した map の作り直し](#pin-した-map-の作り直し) の手順に従ってください。通常の再起動は次の手順で行います。

1. 可能であれば、SID を減らすか BGP で切り離すなどして上流ルーティングで draining を行います。
2. `vinberod` を停止します。
3. 必要であれば `ip link set dev <iface> xdp off` を実行します。`graceful_restart` 有効時は次の daemon が link を引き継ぐため実行しないでください。
4. 元の起動オプション (`vinberod --bgp-enabled -c vinbero.yml` など) で再起動します。Ethernet Segment と L2 headend 回線の復元、Bridge / VRF の reconcile、`vrf_id`・実行時 AC・ingress policy の復元、XDP attach (`graceful_restart` では引き継ぎ)、API で作成した binding と locator の復元が自動で実行されます。
5. 必要に応じて SID と Headend を再投入します。
   - `pin_maps.enabled: false`: 外部コントローラからすべて再投入してください。
   - `pin_maps.enabled: true`: RPC で登録したエントリは bpffs から復元されるため再投入は不要です。通常は BGP 無効時も含め全 VRF から前回の BGP headend と EVPN entry を [起動時に削除](vrf.md#起動時の-bgp-の-entry-の削除) します。BGP と GR が有効な場合は同一 ASN の対象 entry が [掃除](#graceful-restart) まで転送を続けます。[SR Policy の参照](#in-memory-の採番と-pin-された参照) は別途確認してください。
   - L2 headend 回線、locator、Ethernet Segment、auto-advertise の service SID、および `--bgp-enabled` 時の local SR Policy・local MUP 経路・operator の BGP 広告は、いずれのモードでも `state.json` から自動復元されます。
6. XDP plugin は登録記録から自動で再ロードされるため、ELF を差し替える場合を除き再登録は不要です。新版の検査に反する plugin はロードされず空 slot になるため、ログの警告を確認してください。詳細は [plugin-sdk.md](plugin-sdk.md#kernel-が拒否する-ro-map) を参照してください。control-plane plugin も store から復元されますが、native plugin は新 daemon の native identity (Go version、`go.mod`、`go.sum`、control-plane SDK や native adapter の Go ソースに依存、`identity.go` を参照) が一致する場合だけ復元されます。不一致時はログと `vinbero plugin cplane stats` に `native implementation identity changed` と出て未復元のまま残ります。転送状態は pin に残り委譲経路も built-in applier へ渡りませんが、登録時と同じフラグ・名前で `vinbero plugin cplane register --name <plugin> ...` を再実行するまで更新されません。詳細は [cplane-plugin.md](cplane-plugin.md#保存した登録が今の検査を通らないとき) を参照してください。
7. `vinbero stats show` と `stats slot show` でトラフィックの正常性を確認します。

## 将来拡張候補

次の機能は未実装です。

- cplane plugin が書く MUP uplink の graceful restart
- schema migration ツール (`vinbero admin pin-migrate` などによる capacity 変更の無停止適用)

現状は `pin_maps.enabled: true` で制御状態を保持できますが、capacity や schema の変更時にはリロードが必要です。また、XDP の attach は `graceful_restart` が無効であれば起動ごとにやり直します。
