# Device の実行時 attach

`internal.devices` に書いた interface は起動時に data plane に載ります。一方、CNI plugin が pod ごとに作る veth のように起動後に作成される interface は載せられませんでした。`DeviceService` を使うと、daemon を止めずに interface を attach / detach し、その状態を再起動後も維持できます。

## attach の単位

attach は interface ごとに管理します。1 つの attach は、XDP の entry program である `vinbero_main` と、TCX ingress の program である `vinbero_tc_ingress` の組です。`vinbero_tc_ingress` は BUM 転送と、decap したパケットの neighbour 解決に使います。

- TCX を先に attach し、XDP の attach に失敗したら TCX を外してエラーを返します。片方だけ載った interface は残りません。TCX を先にするのは、`vinbero_main` が XDP の metadata で `vinbero_tc_ingress` にパケットを渡すためです。詳細は [forwarding_model.md](forwarding_model.md) を参照してください。TCX の無い interface で XDP が動くと、渡したパケットを kernel が転送してしまいます。XDP の無い TCX では metadata を書く program が無いため、TC が metadata を受け取るのは別の XDP program が metadata 付きで redirect したフレームだけです。通常は `vinbero_main` が動いていればその metadata を消します。detach は XDP から外すため、外す間も同じ安全な状態を通ります。
- mode は XDP の attach mode で、`driver`、`generic`、`offload` のいずれかを指定します。省略時は `internal.bpf.device_mode` を使います。`internal.bpf.device_mode` が不正な場合、`internal.devices` が空でも起動を拒否します。veth のように native XDP の挙動が kernel に依存する interface では、attach ごとに `generic` を指定できます。
- 同じ mode で attach 済みの interface を attach し直すと成功します。XDP の link がその interface にまだ載っているか確認し、interface が削除されて別の実体が名前と ifindex を引き継いでいれば新しい interface を attach し直し、古い記録の link を閉じます。別の mode で attach し直すと `FAILED_PRECONDITION` で拒否するため、先に detach します。
- いずれかの bridge domain が xdp モードで動くとき、`internal.bpf.device_mode` と異なる mode の attach は `FAILED_PRECONDITION` で拒否します。対象となるのは、`settings.l2.bum_mode: xdp` または `settings.l2.bridge_domains[]` の上書きがあり、host が xdp モードに対応している場合です。xdp モードの BUM 用 BPF program は単一の XDP mode 向けに作られるためです。詳細は [xdp モードの BUM](#xdp-モードの-bum) を参照してください。
- `internal.devices` の interface も同じ経路で attach します。config が所有するため state file には記録せず、detach を拒否し、mode は `internal.bpf.device_mode` に固定します。
- daemon は起動時に BUM のコピーを通す copy device である `vinbero-bum`（[fdb_vrf.md](fdb_vrf.md#bum転送)）を作成し、その TCX ingress に `vinbero_tc_ingress` だけを載せます。DeviceService はこの device への attach を `FAILED_PRECONDITION` で拒否します。copy device に XDP program を載せると、コピーがもう一度 XDP を通ってしまうためです。

bpf_link は既定では pin しません。attach は daemon の生存期間に縛られ、daemon が終了すると kernel から外れます。再起動後の復旧は state file からの再 attach で行い、[persistence.md](persistence.md) で扱う他の資源と同じ考え方です。`settings.graceful_restart.enabled` が有効なときは link を pin し、daemon が止まっても attach したまま残します。次の daemon は [persistence.md の XDP program の attach](persistence.md#xdp-program-の-attach) の手順でその link を引き継ぎます。

## attach 前の port の確認

vinberod は XDP を attach する前に、interface 名と altname で指定した [AC](vrf.md) を、現在の ifindex に設定した VLAN と VRF に照らし合わせます。
port の作り直しで対応が変わった場合は、その port の reconcile を 1 回実行し、もう一度確認してから attach します。
ifindex を指定して link を読み取れなかったときは、1 回だけ再試行します。
その間に port が再び変わった場合、link を読み取れないままの場合、map や policy の書き込みに失敗した場合は attach しません。
packet が global VRF や別の tenant に入るおそれがあるためです。
interface の状態とエラーの内容を確認してから再試行してください。

### port の改名と ifindex の再利用

ifindex に別の名前で指定した tenant の entry が残っていて、現在の port に同じ VLAN の AC がない場合、`DeviceAttach` は `FAILED_PRECONDITION` を返します。
AC を変更する前に、エラーに表示された名前、ifindex、VLAN、VRF を確認してください。

- attach していない port を **改名**しても、AC は以前の名前のままです。
  config で AC を指定した port を attach 中に改名し、detach してから再び attach するときにも、同じエラーが出ることがあります。
  vinberod が attach 中の改名を確認すると、実行時に追加した AC は新しい名前に更新しますが、config の AC は名前を変えません。
  port を同じ tenant に残すには、attach の前に現在の名前で AC を追加してください。
  config に古い名前が残っていれば、そちらも直してください。
- 別の port が **ifindex や名前を再利用**していることもあります。
  別の port が今も使う AC は残してください。
  attach する port を global VRF に入れる場合は、エラーに表示された VRF と VLAN を指定して `vinbero vrf ac-remove --vrf <VRF> --interface <現在の名前> --vlan <VLAN>` を実行してから再試行してください。
  この port にはその AC がないため何も削除されませんが、全体の reconcile が走り、以前の entry が消えます。

attach を拒否するのは、以前の entry が残っている間だけです。
vinberod は AC や ingress policy を変更する RPC のたびに全体を reconcile します。
別の port の AC を変更したときも同じです。
この処理で detach 中の port の entry が消えると、新しい名前に AC がなくても同じ attach が成功します。
このとき、port は v0.2.1 と同じく global VRF（`vrf_id` 0）に入ります。
tenant の port を attach する前に、現在の名前で AC があることを確認してください。

vinberod が attach 中の port の削除を確認した場合、新しい port が同じ ifindex を使っても、`global` の AC は引き継ぎません。
default-deny が有効な場合は、新しい port の現在の名前で AC を追加すると通信が通ります。
一方、detach した後に port を削除すると、`global` の entry が残ることがあります。
同じ ifindex を使う別の port を attach する前に、AC を確認し、同じコマンドを `--vrf global` で実行して entry を消してください。

### bridge と VRF への所属

attach は interface の master を変更しません。
削除して作り直した port には master がありませんが、vinberod はそのまま attach します。
このとき warning を 1 回出し、port、member として記録してある bridge または VRF device、元に戻すコマンドを示します。
コマンドは、bridge なら `vinbero vrf bridge-member-add`、VRF device なら `ip link set dev <port> master <VRF device>` です。
元に戻すまでの間も、XDP は port を AC で分類します。
ただし、ARP、ND、ICMP など XDP が kernel に渡す packet は、その bridge や VRF device に入りません。

記録だけでは、その port が今どの tenant のものかは分かりません。
元に戻す前に確認してください。
vinberod は次の起動時に、記録にあって master のない member を元に戻します。ただし、AC が別の VRF にある port と、config が別の device の member とする port は戻しません。詳しくは [persistence.md](persistence.md#起動時の-member) を参照してください。
port がもう bridge の member でなければ、`vinbero vrf bridge-member-remove` で記録から外してください。
L2 headend の回線がある port を VRF device に戻す場合は、先に [encap の外側の経路](vrf.md#encap-の外側の経路)を参照してください。

## API

| 操作 | RPC | CLI |
|---|---|---|
| attach | `DeviceService/DeviceAttach` | `vinbero device attach --name I [--mode generic]` |
| detach | `DeviceService/DeviceDetach` | `vinbero device detach --name I` |
| 一覧 | `DeviceService/DeviceList` | `vinbero device list` |

`device list` の `SOURCE` 列は、`internal.devices` 由来なら `config`、RPC で attach したものなら `api` です。`RX_VLAN_OFFLOAD` 列は [RX VLAN offload](#rx-vlan-offload) で説明します。

| 状況 | 結果 |
|---|---|
| interface 名が不正（空、15 byte 超、`/` を含むなど）または mode が不明 | `INVALID_ARGUMENT` |
| attach 対象の interface が存在しない、または detach 対象の interface はあるが attach されていない | `NOT_FOUND` |
| 別の mode で attach 済み、`internal.devices` の device を detach しようとした、または copy device（vinberod の alias が付いた `vinbero-bum`）を attach しようとした | `FAILED_PRECONDITION` |
| ifindex に[別の名前](#port-の改名と-ifindex-の再利用)の tenant の entry が残っていて port に同じ VLAN の AC がない、または attach の途中で port か AC が再び変わった | `FAILED_PRECONDITION` |
| interface を読み取れない、または port の AC を map や policy に書き込めない | `INTERNAL` |
| detach 対象の interface がすでに消えている（link の削除イベントで記録が先に消えた場合も含む） | 成功し、state からも消します |
| attach されていないが state に記録が残っている（前回の detach で state 書き込みに失敗した場合や、再起動時に attach できなかった場合） | 成功し、state を書き直します |
| attach 済みの interface を別の名前（altname や、daemon がまだ追っていない改名後の名前）で attach / detach した | その device の attach として扱います。attach は 2 つ目を作らず現在の attach をその名前で返します（別 mode なら `FAILED_PRECONDITION`）。detach はその device を外します |
| daemon が追った改名の前の名前で detach した（その名前の interface は無い） | その device を外し、state からも消します |

CNI の DEL は冪等である必要があるため、呼び出し側は detach の `NOT_FOUND` を成功として扱えます。

1 つの interface に持てる attach は 1 つだけです。2 つ目を作ると、`graceful_restart` では 1 つ目が pin した link を 2 つ目が引き継ぎます。その結果、片方の名前を detach して pin を外しても、もう片方の link が XDP を残してしまいます。以前の build で 2 度 attach された場合など、起動時の state に同じ interface が 2 つの名前で残っていることがあります。その場合は 1 回だけ attach し、重複する記録を外します。

## 永続化と再起動

RPC で attach した device は state file（`settings.state_path`）の `devices` に名前と mode を記録します。

```json
{
  "vrfs": [],
  "bridges": [],
  "devices": [{"name": "veth1a2b3c", "mode": "generic"}]
}
```

起動時の順序は次のとおりです。

1. `netresource.Reconcile` が VRF と bridge を復元します。
2. [vrf.md](vrf.md#永続化と-boot) のとおり VRF object を復元し、`ingress_vrf_map` と policy を書きます。あわせて [vrf.md](vrf.md#起動時の-bgp-の-entry-の削除) のとおり、前回の BGP applier が書いた entry を片付けます。
3. `internal.devices` を attach します。失敗すると起動を中止します。
4. state の `devices` を記録された mode で attach し直します。

手順 4 は fail-closed にしていません。1 つの veth のために node 全体の data plane を止めないためです。

- daemon の停止中に pod が消えたり host が再起動したりして interface が消えている entry と、mode が不正な entry は、warning を出して state から外します。
- それ以外の理由で attach に失敗した entry は、warning を出して state に残します。一時的な失敗で device を忘れないためです。次の起動で attach し直し、不要なら `DeviceDetach` で記録を消せます。
- `internal.devices` に移った名前の entry は、config が所有するため外します。
- `graceful_restart` では、手順 3 と 4 で pin した link を引き継ぎ、引き継げなかった device だけを新しく attach します。手順 4 の後、どの device にも引き継がれなかった pin（config や state から外れた device、attach し直せなかった device）を外します。`DeviceDetach` と interface の消滅でも pin を外します。

state への書き込みに失敗した場合、attach / detach の結果は残したままエラーを返します。attach は retry すれば state も書き直します。detach の retry は、device がすでに外れていても state を書き直して成功します。

## 消えた interface の後始末

interface を削除すると kernel は XDP と TCX を外します。daemon の記録は次のように片付けます。

- daemon は netlink の link イベント（`RTM_DELLINK`）を購読し、attach 中の interface が削除されるとその記録を閉じて state からも外します。bridge から port が外れたときも family `AF_BRIDGE` の `RTM_DELLINK` が届くため、ifindex で引き直して interface が本当に無いことを確かめてから外します。
- attach は interface を ifindex で指します。attach 中の interface を `ip link set eth1 name cust1` のように改名しても、kernel も daemon も XDP と TCX を外しません。link イベント（`RTM_NEWLINK`）または定期 sweep で新しい名前を見つけると、メモリ上の記録と state の記録を新しい名前に書き換え、次の起動でも新しい名前で attach します。その interface を指す実行時の VRF の AC も、[vrf.md](vrf.md) のとおり新しい名前に変えます。2 つの interface が名前を入れ替えたときも、それぞれの記録が自分の interface に追従します。`internal.devices` の device は新しい名前で attach したまま残しますが、config は古い名前を指したままなので warning を出します。次の起動の前に config を直してください。daemon 停止中の改名は追えないため、名前しか残らない state の古い記録は消えた interface として外れます。
- 同じ契機で、その interface の `headend_l2` entry も消します。entry の key は ifindex であり、interface が消えると名前で指定できなくなるためです。attach していない interface の entry も対象で、xdp モードの BUM の devmap もこのとき組み直します。interface の名前を解決できない `HeadendL2Delete` は、消えた interface の保存済み回線がその名前と VLAN で残っていれば削除して成功を返します。名前の誤りや改名済みの interface、あるいは link の購読がすでに消した回線のように一致する保存済み回線が無ければ、対象ごとに `not found` を返します。teardown の途中の呼び出し側は、`not found` をすでに存在しない状態として扱えます。
- 同じ契機と 1 分ごとの sweep で、`FdbCreate` がその ifindex を `oif` にして書いた静的な FDB entry も消して log に出します。学習がその MAC を存在する port で取り直せるようにするためです。詳細は [bridge_domain.md](bridge_domain.md) を参照してください。
- 受信 buffer の溢れなどで購読が終わった場合は 1 秒待って購読し直し、失敗するたびに最大 30 秒まで待ち時間を倍にします。購読のたびに全 interface を 1 回 dump して消えた記録を外すため、購読していない間の削除も取りこぼしません。log は [vrf.md](vrf.md#encap-の-next-hop-の-neighbour) の encap 用 next hop の keeper と同じく、状態が変わったときだけ出します。
- link の購読と dump に使う netlink socket は route family（`NETLINK_ROUTE`）だけです。ほかの family の socket は開かないため、vinberod の起動で `xfrm_user` などの kernel module が読み込まれることはありません。NIC の RX VLAN offload は generic netlink socket（`NETLINK_GENERIC` の `ethtool` family）で読み、最初の NIC を attach したときに開きます。
- `DeviceList` は状態を変更しません。1 回の dump で interface を引き、消えた interface の記録を一覧から除くだけです。attach は記録上の名前で載り、改名された interface の名前は link イベントまたは sweep が記録を書き換えたときに変わります。
- `DeviceAttach` は、作り直された veth など同じ名前で ifindex が変わった interface を見つけると、古い interface を ifindex で引き直します。別の名前で残っていれば改名とみなして記録を新しい名前に移し、消えていれば古い link を閉じたうえで、新しい interface を attach します。
- `DeviceDetach` は interface が消えていても成功します。

## RX VLAN offload

RX VLAN offload が有効な NIC は、受信フレームから VLAN tag を外してフレームとは別に driver へ渡します。対象は `rx-vlan-hw-parse`（ethtool では `rxvlan`）と、802.1ad の外側 tag 向けの `rx-vlan-stag-hw-parse` です。このため XDP には tag の無いフレームが見えます。driver の buffer を使う native mode でも同じです。generic mode でも kernel は tag を戻さずに program を動かすため、やはり tag が見えません。

結果として、data plane はそのフレームを port の untagged フレームとして分類します。[vrf.md](vrf.md#ingress-facet) のとおり front door は `{port, 0}` を引くため、フレームは AC `{port, 0}` の VRF に入ります。その AC が無く default-deny も無効なら vrf 0 に入ります。その port の VLAN 付き AC、L2 headend の circuit、service proxy の戻りには一致しません。802.1ad の offload では、QinQ のフレームが内側の tag で分類されます。さらに generic mode では tag がフレームの外に残ります。そのため program が `XDP_TX` や redirect でフレームを送出すると、組み立てた内容に関わらず kernel が tag を付け直すことがあります。

vinberod は attach する device ごとに offload を次のように扱います。

- attach 前の無効化: XDP と TCX の link を載せる前に、2 つの feature を ethtool netlink で読みます。有効で device が変更を許すものを無効にして log に出し、要求の結果に関わらず状態を読み直します。kernel が変更を適用した後に要求が失敗することがあるためです。両方を同時に有効にできない ice のような driver は、802.1Q の feature が無効になると要求済みの 802.1ad の feature を有効にするため、vinberod はそれも無効にします。graceful restart で program を差し替えられず device を attach し直すときも、新しい XDP link の前に同じ処理を行います。
- 失敗時と detach 時の復元: 無効化の後に attach に失敗した場合は、device に別の XDP program が載っていても有効に戻します。失敗した attach は自身の XDP link を残しません。また device が data plane から外れるときも、vinberod が無効にした feature を有効に戻します。対象は `DeviceDetach`、graceful restart でない daemon の停止、graceful restart で attach し直せなかった device、次の起動で attach しなくなった device です。有効に戻すときは `ethtool -K` と同じく device の要求設定を書き、operator が先に無効にしていた feature は無効のまま保ちます。
- 変更できない device の扱い: feature を変更できない device（有効のまま固定）や、権限不足や driver の拒否で変更に失敗した device も、これまでどおり attach して転送を続けます。この場合は上記の状況を述べる warning を出します。
- driver への影響: offload を無効にすると driver の設定が変わります。ixgbe、i40e、ice、mlx5、igb、igc、nfp などの多くの driver は register の書き込みか firmware の command で反映します。一方 bnxt_en、mlx4、e1000e のように ring を作り直したり device を reset したりする driver もあり、attach と detach の両方で一時的に転送が止まります。XDP を attach しただけで自動的に offload を無効にする driver はありません。
- 監視と再無効化: device watch は attach 中の NIC の link 更新のたび（`ethtool -K eth1 rxvlan on` のような feature 変更でも通知されます）と定期 sweep で feature を読み直し、有効に戻されたものを再び無効にして warning を出します。offload が有効のまま変えられない device については warning を繰り返しません。
- 永続化ファイルへの記録: vinberod は無効にした feature を ifindex ごとに kernel の boot ID とあわせて `<state_path>.rx-vlan-offload` に記録します。lock file と同じく state file ごとの file です。記録は変更の前に書き、feature が有効に戻るか、device が消えるか、要求後も有効なままになるまで消さないため、crash や要求失敗でも失われません。変更要求で driver が反映に失敗しても kernel は要求設定を残すため、有効なままの feature については要求設定を有効に戻し、後続の feature 更新が記録なしに無効化しないようにしたうえで、次の監視時に driver へ再要求します。
- 記録の読み書き失敗と保護: 記録を書けない場合は offload を変更せず、offload が有効（`on`）のまま warning を出して attach します。読めない記録 file は次の確認時に読み直し、読めるまで上書きも offload の変更もしません。kernel の boot ID を読めないときも変更しません。形式が記録でない file は warning を出して捨てます。
- 再起動・crash・改名時の扱い: graceful restart では daemon が止まっても device の attach と offload の無効状態が残り、次の process が記録を読んで後の detach で有効に戻します。crash の後は、次の起動で attach し直さない device の offload を有効に戻し、attach 前に起動が失敗した場合はその停止処理で有効に戻します。detach に失敗して XDP program が残っている device の offload は無効のまま保ち、lookup や復元要求に失敗した項目も記録に残して device watch の sweep でやり直します。これらの log は理由が変わったときだけ出します。記録は ifindex で指すため改名された NIC でも復元できます。あわせて daemon の network namespace と driver が提供する永続 MAC address も保持し、別の software device や別 NIC に ifindex が移った記録、別 network namespace の記録は削除します。reboot 後は driver が既定値で始まるため、別 boot の記録は捨てます。
- software の device: veth、bond、team、vlan、macvlan のように link kind を持つ device は変更せず、log も出しません。これらの device 自身は tag を外さず、tag がフレームの外にあるのはフレームを渡す側（既定で `tx-vlan-hw-insert` が有効な veth の peer や、自身の offload を持つ bond の port）が原因です。vinberod はどちらも変更しません。peer が tag 付きフレームを送る veth では、peer 側の `tx-vlan-hw-insert` と `tx-vlan-stag-hw-insert` を無効にしてください。
- feature を持たない device: virtio_net、ena、gve のように対象 feature を持たない device には何もせず、log も出しません。

`vinbero device list` の `RX_VLAN_OFFLOAD` 列（`Device` の `rx_vlan_offload`）には、attach 時または device watch が最後に確認したときの状態を表示します。

| 値 | 意味 |
|---|---|
| `off` | device は tag をフレームに残します |
| `turned-off` | vinberod が offload を無効にしており、detach で有効に戻します |
| `on` | offload が有効で、vinberod は無効にできませんでした。tag 付きのフレームは tag の無い状態で XDP に届きます |
| `software` | software の device です。tag の扱いはフレームを渡す側の device で決まります |
| `unknown` | feature を読めませんでした。変更の直後に読めなかった場合もこの値になり、理由は warning に出ます。そのとき無効にした feature は記録に残ります |

## bridge member の実行時追加

L2 で使う veth は bridge に enslave する必要があります。`VrfService` の `VrfBridgeMemberAdd` と `VrfBridgeMemberRemove`（CLI は `vinbero vrf bridge-member-add|bridge-member-remove --vrf X --interface I`）は、attach 済みの bridge facet に port を 1 つずつ追加・削除します。呼び出し側が直接 `ip link set master` を実行すると state と食い違い、再起動時の Reconcile で member が失われるため、必ずこの RPC を通してください。

- add は port を enslave し、state の bridge record の `runtime_members` に記録します。すでに member なら何もせず成功します。別の device に enslave されている port は付け替えずに拒否します。追加した port を別の管理 device の記録がまだ持っていれば（Vinbero の外で外された port）、その記録から外します。
- remove は port を release し、`members` と `runtime_members` の両方から外します。記録が port を別の名前（altname）で持っていても外します。port が消えている場合や member でない場合も成功します。
- config file の `vrfs.entries[].bridge.members` に書いた port の remove は `FAILED_PRECONDITION` で拒否します。config は起動のたびにこの port を enslave し直すため、外すには config から消して再起動し、そのあと `vinbero vrf bridge-member-remove` を実行します。起動時は bridge の記録にある port も enslave し直すため、再起動だけでは port は bridge に残ります。この拒否は config に書いた VRF と bridge の組に対してだけ働き、その bridge を detach して別の bridge を attach した場合は同じ port でも外せます。
- Reconcile は attach 時に指定した `members` が欠けていれば起動を拒否します。一方 `runtime_members` の port が消えている場合や別の device に enslave されている場合は、warning を出して外し、起動を続けます。lookup や enslave がそれ以外の理由で失敗した port は warning を出して記録に残し、次の起動で enslave し直します。
- attach 時に指定した port は、別の device に enslave されていれば付け替えます。実行時に足した port は付け替えずに拒否します。
- `VrfShow` の bridge の `members` は、`members` と `runtime_members` の両方を合わせたものです。

member の追加と削除は `VrfBridgeAttach` と同じ mutex の下で行います。FDBWatcher と EVPN は bridge 単位で動くため、member の増減では何もしません。

## xdp モードの BUM

xdp モードの BUM（[bum_mode.md](bum_mode.md)）の devmap と `bum_tx_map` は、`headend_l2` の AC、`bd_peer` の flood slot、および経路から組み立てます。どの device に XDP が attach されているかは参照しないため、実行時の attach と detach で devmap を組み直す必要はありません。

- AC は `HeadendL2Create` の時点で、uplink は flood slot の経路が解決した時点で devmap と `bum_tx_map` に入ります。attach の順序は問いません。
- detach した device の entry は残ります。その device へ送るコピーの扱いは attach の有無で変わりません。
- interface を削除すると、kernel が devmap から entry を外します。

## 排他

attach の表は `pkg/vinbero` が 1 つの mutex で守ります。実行時の attach・detach・list に加え、起動時の再 attach と終了時の一括 detach もこの mutex の下で行います。メモリ上の state の変更も mutex の中で完了させます。

実行時の attach と detach は mutex を放してから state file の書き込みを待つため、その間の操作は 1 回の書き込みにまとまります。ただし attach されていない device の detach をやり直す場合は mutex の下で書き込みます。この仕組みにより、同じ interface への attach と detach が並行しても、kernel と state の順序は入れ替わりません。`DeviceService` の handler 自体は lock を持ちません。

## 関連ドキュメント

- [persistence.md](persistence.md): state file と再起動時の挙動
- [vrf.md](vrf.md): VRF オブジェクトと bridge facet
- [configuration.md](configuration.md): `internal.devices` と `internal.bpf.device_mode`
- [cni.md](cni.md): `DeviceService` で pod の veth を載せる CNI plugin
