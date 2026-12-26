# Device の実行時 attach

`internal.devices` に書いた interface は起動時に data plane に載りますが、起動後に作られる interface (CNI plugin が pod ごとに作る veth など) は載せられませんでした。`DeviceService` は daemon を止めずに interface を attach / detach し、その状態を再起動後も保ちます。

## attach の単位

attach は interface ごとに管理します。1 つの attach は XDP の entry program (`vinbero_main`) と TCX ingress の program (`vinbero_tc_ingress`、BUM と、decap したパケットの neighbour 解決に使います) の組です。

- TCX を先に attach し、XDP の attach に失敗したら TCX を外して失敗を返します。片方だけ載った interface は残りません。TCX を先にするのは、`vinbero_main` が XDP の metadata で `vinbero_tc_ingress` にパケットを渡すためです ([forwarding_model.md](forwarding_model.md))。TCX の無い interface で XDP が動くと、渡したパケットを kernel が転送してしまいます。XDP の無い TCX では metadata を書く program がいないので、TC の program が metadata を受け取るのは、ほかの XDP program が metadata を付けたまま redirect してきたフレームだけです (`vinbero_main` が動いていれば消す metadata です)。detach は XDP から外すので、外す間も同じ状態を通ります
- mode は XDP の attach mode で、`driver` / `generic` / `offload` のいずれかです。指定しなければ `internal.bpf.device_mode` を使います。`internal.bpf.device_mode` が不正なら、`internal.devices` が空でも起動を拒否します。veth のように native XDP の挙動が kernel に依存する interface は、attach ごとに `generic` を指定できます
- 同じ mode で attach 済みの interface を attach し直すと成功します。XDP の link がその interface にまだ載っているかを読み、interface が削除されて別の interface が名前と ifindex を引き継いでいれば、新しい interface を attach し直し、古い記録の link を閉じます。別の mode で attach し直すと `FAILED_PRECONDITION` で拒否するので、先に detach します
- いずれかの bridge domain が xdp モードで動くとき (`settings.l2.bum_mode: xdp` または `settings.l2.bridge_domains[]` の上書きがあり、host が xdp モードに対応している場合)、`internal.bpf.device_mode` と違う mode の attach は `FAILED_PRECONDITION` で拒否します。xdp モードの BUM の BPF program は 1 つの XDP mode 向けに作られるためです (下の「xdp モードの BUM」を参照)
- `internal.devices` の interface も同じ経路で attach します。config が持ち主なので state file には記録せず、detach は拒否し、mode は `internal.bpf.device_mode` に固定します
- daemon は起動時に、BUM のコピーを通す copy device (`vinbero-bum`、[fdb_vrf.md](fdb_vrf.md#bum転送)) を作り、その TCX ingress に `vinbero_tc_ingress` だけを載せます。DeviceService は attach を `FAILED_PRECONDITION` で拒否します。copy device に XDP の program を載せると、コピーがもう一度 XDP を通ります

bpf_link は既定では pin しません。attach は daemon の lifetime に縛られ、daemon が終了すると kernel から外れます。再起動後の復旧は state file からの再 attach で行います ([persistence.md](persistence.md) の他の資源と同じ考え方です)。`settings.graceful_restart.enabled` のときは link を pin し、daemon が止まっても attach したまま残します。次の daemon はその link を引き継ぎます ([persistence.md の XDP program の attach](persistence.md#xdp-program-の-attach))。

## API

| 操作 | RPC | CLI |
|---|---|---|
| attach | `DeviceService/DeviceAttach` | `vinbero device attach --name I [--mode generic]` |
| detach | `DeviceService/DeviceDetach` | `vinbero device detach --name I` |
| 一覧 | `DeviceService/DeviceList` | `vinbero device list` |

`device list` の `SOURCE` 列は、`internal.devices` 由来なら `config`、RPC で attach したものなら `api` です。`RX_VLAN_OFFLOAD` 列は [RX VLAN offload](#rx-vlan-offload) で説明します。

| 状況 | 結果 |
|---|---|
| interface 名が不正 (空、15 byte 超、`/` を含むなど) / mode が不明 | `INVALID_ARGUMENT` |
| attach 対象の interface が存在しない / detach 対象の interface はあるが attach されていない | `NOT_FOUND` |
| 別の mode で attach 済み / `internal.devices` の device を detach しようとした / copy device (vinberod の alias が付いた `vinbero-bum`) を attach しようとした | `FAILED_PRECONDITION` |
| detach 対象の interface が既に消えている (link の削除イベントで記録が先に消えた場合も) | 成功 (state からも消す) |
| attach されていないが state に記録が残っている (前回の detach で state の書き込みに失敗した、再起動時に attach できなかった) | 成功 (state を書き直す) |
| attach 済みの interface を別の名前 (altname、または daemon がまだ追っていない改名後の名前) で attach / detach した | その device の attach として扱う。attach は 2 つ目の attach を作らず、今の attach をその名前で返す (別の mode なら `FAILED_PRECONDITION`)。detach はその device を外す |
| daemon が追った改名の前の名前で detach した (その名前の interface は無い) | その device を外す (state からも消す) |

CNI の DEL は冪等である必要があるので、呼び出し側は detach の `NOT_FOUND` を成功として扱えます。

1 つの interface に attach は 1 つだけです。2 つ目を作ると、`graceful_restart` では 1 つ目が pin した link を 2 つ目が引き継ぎ、片方の名前の detach が pin を外しても、もう片方の link が XDP を残します。起動時の state に 1 つの interface が 2 つの名前で記録されていれば (以前の build で 2 度 attach した場合)、1 度だけ attach し、もう 1 つの記録を外します。

## 永続化と再起動

RPC で attach した device は state file (`settings.state_path`) の `devices` に名前と mode を記録します。

```json
{
  "vrfs": [],
  "bridges": [],
  "devices": [{"name": "veth1a2b3c", "mode": "generic"}]
}
```

起動時の順序は次のとおりです。

1. `netresource.Reconcile` が VRF と bridge を復元します
2. VRF object を復元し、`ingress_vrf_map` と policy を書きます ([vrf.md](vrf.md#永続化と-boot))。前回の BGP applier が書いた entry を片付けます ([vrf.md](vrf.md#起動時の-bgp-の-entry-の削除))
3. `internal.devices` を attach します。失敗すると起動を中止します
4. state の `devices` を記録された mode で attach し直します

4 は fail-closed にしていません。1 つの veth のために node 全体の data plane を止めないためです。

- interface が消えている entry (daemon の停止中に pod が消えた、host が再起動した) と mode が不正な entry は、warning を出して state から外します
- それ以外の理由で attach に失敗した entry は、warning を出して state に残します。一時的な失敗で device を忘れないためです。次の起動で attach し直し、不要なら `DeviceDetach` で記録を消せます
- `internal.devices` に移った名前の entry は、config が持ち主になるので外します
- `graceful_restart` では、3 と 4 で pin した link を引き継ぎ、引き継げなかった device だけを新しく attach します。4 の後、どの device にも引き継がれなかった pin (config から外した device、state から外れた device、attach し直せなかった device) を外します。`DeviceDetach` と interface の消滅でも pin を外します

state への書き込みに失敗した場合、attach / detach の結果は残したままエラーを返します。attach は retry すれば state も書き直します。detach の retry は、device が既に外れていても state を書き直して成功します。

## 消えた interface の後始末

interface を削除すると kernel は XDP と TCX を外します。daemon の記録は次のように片付けます。

- daemon は netlink の link イベント (`RTM_DELLINK`) を購読し、attach 中の interface が削除されると、その記録を閉じて state からも外します。bridge から port が外れたときも `RTM_DELLINK` (family `AF_BRIDGE`) が届くので、ifindex で引き直して interface が本当に無いことを確かめてから外します
- attach は interface を ifindex で指します。attach 中の interface を改名 (`ip link set eth1 name cust1`) しても kernel は XDP と TCX を外さず、daemon も外しません。link イベント (`RTM_NEWLINK`) と下の sweep で新しい名前を見つけると、その記録と state の記録を新しい名前に書き換えるので、次の起動も新しい名前で attach します。その interface を指す実行時の VRF の AC も新しい名前に変えます ([vrf.md](vrf.md))。2 つの interface が名前を入れ替えたときも、それぞれの記録が自分の interface に付いていきます。`internal.devices` の device は新しい名前で attach したまま残しますが、config は古い名前を指したままなので warning を出します。次の起動の前に config を直してください。daemon の停止中の改名は追えません。state の記録には名前しか無いので、古い名前の記録は消えた interface として外れます
- 同じ契機で、その interface の `headend_l2` entry も消します。entry の key は ifindex で、interface が消えると名前で指定できなくなるためです。attach していない interface の entry も対象です。xdp モードの BUM の devmap もこのとき組み直します。interface の名前を解決できない `HeadendL2Delete` は、消えた interface の保存済み回線がその名前と VLAN で残っていれば削除して成功を返します。名前の間違い、改名された interface、link の購読がすでに消した回線のように一致する保存済み回線が無ければ、対象ごとの `not found` を返します。teardown の途中の呼び出し側は `not found` を「既に無い」として扱えます
- 同じ契機と 1 分ごとの sweep で、`FdbCreate` がその ifindex を `oif` にして書いた静的な FDB entry も消して log に出します。学習がその MAC を存在する port で取れるようにするためです ([bridge_domain.md](bridge_domain.md))
- 購読が終わった場合 (受信 buffer の溢れなど) は 1 秒待って購読し直し、失敗するたびに待ち時間を倍にします (最大 30 秒)。購読のたびに、まず全 interface を 1 回 dump して消えた記録を外すので、購読していない間の削除も取りこぼしません。log は encap の next hop の keeper と同じく、状態が変わったときだけ出します ([vrf.md](vrf.md#encap-の-next-hop-の-neighbour))
- link の購読と dump に使う netlink の socket は route の family (`NETLINK_ROUTE`) だけです。そのためにほかの family の socket は開かないので、vinberod の起動で `xfrm_user` などの kernel module が読み込まれることはありません。NIC の RX VLAN offload (下記) は generic netlink の socket (`NETLINK_GENERIC`、`ethtool` family) で読みます。この socket は最初の NIC を attach したときに開きます
- `DeviceList` は何も変更しません。1 回の dump で interface を引き、消えた interface の記録は一覧から除くだけです。attach はその記録の名前で載ります。改名された interface の名前は、上の link イベントか sweep が記録を書き換えたときに変わります
- `DeviceAttach` は、同じ名前で ifindex が変わった interface (作り直された veth) を見つけると、古い interface を ifindex で引き直します。別の名前で残っていれば (改名) その記録を新しい名前に移し、消えていれば古い link を閉じます。そのうえで新しい interface を attach します
- `DeviceDetach` は interface が消えていても成功します

## RX VLAN offload

RX VLAN offload (`rx-vlan-hw-parse`。ethtool では `rxvlan` とも呼びます。802.1ad の外側の tag は `rx-vlan-stag-hw-parse`) が有効な NIC は、受け取ったフレームから VLAN tag を外し、フレームとは別に driver へ渡します。すると XDP には tag の無いフレームが見えます。native mode (driver の buffer) でも generic mode (kernel は tag を見る前に program を動かし、tag をフレームに戻しません) でも同じです。data plane はそのフレームを port の untagged のフレームとして分類します。front door は {port, 0} を引くので ([vrf.md](vrf.md#ingress-facet))、フレームは AC {port, 0} の VRF に入り、その AC が無く default-deny が無効なら vrf 0 に入ります。その port の VLAN 付きの AC、L2 headend の circuit、service proxy の戻りには一致しません。802.1ad の offload では、QinQ のフレームが内側の tag で分類されます。generic mode では tag はフレームの外に残ったままなので、program がフレームを送り出すと (XDP_TX、redirect)、program が何を組み立てたかに関わらず kernel が tag を付け直すことがあります。

vinberod は attach する device ごとに offload を次のように扱います。

- XDP と TCX の link を載せる前に、2 つの feature を ethtool netlink で読みます。有効で、device が変更を許すものを無効にし、log に出し、要求の結果に関わらず読み直します (kernel が変更した後に要求が失敗することがあります)。両方を同時に有効にできない driver (ice) は、802.1Q の feature が無効になると、求められている 802.1ad の feature を有効にするので、vinberod はそれも無効にします。graceful restart で program を差し替えられず device を attach し直すときも、新しい XDP の link の前に同じことをします。その後 attach に失敗したら有効に戻します。device に別の XDP の program が載っていても同じです (失敗した attach は自身の XDP の link を残しません)。無効にしたものは、device が data plane から外れるときに有効に戻します。外れるのは `DeviceDetach`、graceful restart でない daemon の停止、graceful restart で attach し直せなかった device、次の起動で attach しなくなった device です。有効に戻すときは、`ethtool -K` と同じく device が求める設定を書きます。operator が先に無効にしていた feature は無効のままです
- feature を変更できない device (有効のまま固定) と、変更に失敗した device (権限が無い、driver が拒否した) は、これまでどおり attach します。今転送している port は転送を続けます。vinberod は上の結果を述べた warning を出します
- offload を無効にすると driver の設定が変わります。多くの driver は register の書き込みか firmware の command で反映します (ixgbe、i40e、ice、mlx5、igb、igc、nfp)。ring を作り直す driver や device を reset する driver もあり (bnxt_en、mlx4、e1000e)、その間 port は転送を止めます。attach のときと detach のときの両方です。XDP を attach しただけで offload を無効にする driver はありません
- device watch は、attach 中の NIC の link 更新のたびに (`ethtool -K eth1 rxvlan on` のような feature の変更でも届きます) と定期の sweep で feature を読み直し、有効に戻されたものを無効にして warning を出します。offload が有効のまま変えられない device の warning は繰り返しません
- vinberod は無効にしたものを ifindex ごとに、kernel の boot ID と一緒に `<state_path>.rx-vlan-offload` に記録します。lock file と同じく state file ごとの file です。記録は変更の前に書き、feature が有効に戻るか、device が消えるか、要求の後も device の feature が有効なままになるまで消さないので、crash でも要求の失敗でも失われません。要求は device が求める設定を書き、driver が反映に失敗しても kernel はその設定を残します。有効なままの feature について vinberod は求める設定を有効に戻すので、後の device の feature の更新が記録の無いまま無効にすることはなく、次に見るときに driver へもう一度要求します。記録を書けない変更はしません。その device は offload が有効のまま (`on`)、上の warning と一緒に attach します。読めない記録の file は次に見るときに読み直し、それまで上書きしません。読めるまで vinberod は offload を変更しません。kernel の boot ID を読めないときも変更しません。中身が記録でない file は warning を出して捨てます。graceful restart では daemon が止まっても device は attach したまま残り、offload も無効のまま残ります。次の process はこの記録を読み、後の detach で offload を有効に戻します。crash の後は、次の起動が attach し直さない device の offload を有効に戻します。起動がそれらを attach する前に失敗したときは、その停止が有効に戻します。XDP の program がまだ載っている device (detach に失敗した link) の offload は無効のままにし、lookup や要求に失敗した復元も記録に残します。どちらも device watch の sweep がやり直し、理由が変わったときだけ log に出します。記録は device を ifindex で指すので、attach 中に改名された NIC も、後の detach で offload が有効に戻ります。記録には daemon の network namespace と、driver が与えていれば NIC の永続 MAC address も持たせます。その ifindex を今 software の device か別の NIC が持っている記録と、別の network namespace で作った記録は、消すだけです。別の boot の記録は捨てます。reboot の後、driver は自身の既定値で始まるためです
- software の device (veth、bond、team、vlan、macvlan など link kind を持つ device) は変更せず、log も出しません。その device 自身の feature は tag を外しません。tag がフレームの外にあるのは、フレームを渡す側の device がそこに置いたときです。`tx-vlan-hw-insert` が有効な (既定値) veth の peer や、自身の offload を持つ bond の port がそうです。vinberod はどちらも変更しません。peer が tag 付きのフレームを送る veth では、peer の `tx-vlan-hw-insert` (と `tx-vlan-stag-hw-insert`) を無効にします
- feature を持たない device (virtio_net、ena、gve など) には何もせず、log も出しません

`vinbero device list` の `RX_VLAN_OFFLOAD` 列 (`Device` の `rx_vlan_offload`) に、attach のとき、または device watch が最後に見たときの状態を出します。

| 値 | 意味 |
|---|---|
| `off` | device は tag をフレームに残します |
| `turned-off` | vinberod が offload を無効にし、detach で有効に戻します |
| `on` | offload が有効で、vinberod は無効にできませんでした。tag 付きのフレームは tag の無い状態で XDP に届きます |
| `software` | software の device です。フレームを渡す側の device で決まります |
| `unknown` | feature を読めませんでした。変更の直後に読めなかったときもこれです (理由は warning に出ます)。そのとき無効にした feature は記録に残ります |

## bridge member の実行時追加

L2 で使う veth は bridge に enslave する必要があります。`VrfService` の `VrfBridgeMemberAdd` / `VrfBridgeMemberRemove` (CLI は `vinbero vrf bridge-member-add|bridge-member-remove --vrf X --interface I`) は、attach 済みの bridge facet に port を 1 つずつ足し引きします。呼び出し側が直接 `ip link set master` すると state と食い違い、再起動時の Reconcile で member が失われるため、この RPC を通します。

- add は port を enslave し、state の bridge record の `runtime_members` に記録します。既に member なら何もせず成功します。別の device に enslave されている port は付け替えずに拒否します。追加した port を別の管理 device の記録がまだ持っていれば (Vinbero の外で外された port)、その記録からは外します
- remove は port を release し、`members` と `runtime_members` の両方から外します。記録が port を別の名前 (altname) で持っていても外します。port が消えている場合と member でない場合も成功します
- config file の `vrfs.entries[].bridge.members` に書いた port の remove は `FAILED_PRECONDITION` で拒否します。config は起動のたびにこの port を enslave し直すので、外すには config から消して再起動し、そのあと `vinbero vrf bridge-member-remove` で外します。起動は bridge の記録にある port も enslave し直すため、再起動だけでは port は bridge に残ります。拒否は config に書いた VRF と bridge の組に対してだけ働きます。その bridge を detach して別の bridge を attach した場合、同じ port でも外せます
- Reconcile は `members` (attach 時に指定した port) が欠けていれば起動を拒否します。`runtime_members` の port が消えている、またはその名前の port が別の device に enslave されている場合は、warning を出して外し、起動を続けます。lookup や enslave がそれ以外の理由で失敗した port は warning を出して記録に残し、次の起動で enslave し直します
- attach 時に指定した port は、別の device に enslave されていれば付け替えます。実行時に足した port は付け替えずに拒否します
- `VrfShow` の bridge の `members` は両方を合わせたものです

member の追加と削除は `VrfBridgeAttach` と同じ mutex の下で行います。FDBWatcher と EVPN は bridge 単位で動くので、member の増減では何もしません。

## xdp モードの BUM

xdp モードの BUM ([bum_mode.md](bum_mode.md)) の devmap と `bum_tx_map` は、`headend_l2` の AC、`bd_peer` の flood slot、経路から組み立てます。どの device に XDP が attach されているかは参照しないので、実行時の attach と detach で devmap を組み直す必要はありません。

- AC は `HeadendL2Create` の時点で、uplink は flood slot の経路が解決した時点で devmap と `bum_tx_map` に入ります。attach の順序は問いません
- detach した device の entry は残ります。その device へ送るコピーの扱いは attach の有無で変わりません
- interface を削除すると、kernel が devmap から entry を外します

## 排他

attach の表は `pkg/vinbero` が mutex 1 つで守ります。attach / detach / list / 起動時の再 attach と終了時の一括 detach はこの mutex の下で行い、memory 上の state の変更もその中で行います。実行時の attach と detach は mutex を放してから state file の書き込みを待つので、その間の attach と detach は 1 回の書き込みにまとまります (attach されていない device の detach のやり直しは mutex の下で書きます)。そのため同じ interface への attach と detach が並行しても、kernel と state の順序は入れ替わりません。`DeviceService` の handler は lock を持ちません。

## 関連ドキュメント

- [persistence.md](persistence.md): state file と再起動時の挙動
- [vrf.md](vrf.md): VRF オブジェクトと bridge facet
- [configuration.md](configuration.md): `internal.devices` と `internal.bpf.device_mode`
- [cni.md](cni.md): `DeviceService` で pod の veth を載せる CNI plugin
