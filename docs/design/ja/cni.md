# CNI plugin

`vinbero` CNI plugin は pod を Vinbero のテナントに接続します。Multus の secondary network として使う前提です。ClusterIP・DNS・NetworkPolicy は primary CNI が担い、Vinbero はテナント用の追加 interface（`net1` など）だけを受け持ちます。

mode は 2 種類あります。

- L3 mode（既定、`mode: l3`）では、pod を Vinbero の VRF に接続し、pod のアドレスを /32 の VPNv4 経路として広告します。別 node の pod へは SRv6 L3VPN（End.DT4）で届きます。
- L2 mode（`mode: l2`）では、pod を EVPN の bridge domain に接続します。1 つの network の pod は別 node でも同じ Ethernet segment を共有し、同一 subnet の通信、node をまたぐ ARP/ND、BGP による MAC 経路配布を行います。別 node の pod へは SRv6 L2VPN（End.DT2U/DT2M）で届きます。詳細は [L2 mode](#l2-mode) を参照してください。

以下は L3 mode を既定として説明します。L2 mode の差分は [L2 mode](#l2-mode) にまとめます。

## 構成

- binary は `cmd/vinbero-cni`、実装は `pkg/cni` です。CNI 1.0（0.3.1 / 0.4.0 も可）の ADD / DEL / CHECK を実装します。
- node 上の作業は binary 自身が netlink で行い、data plane と BGP の操作は同じ node の vinberod に Connect RPC で頼みます。経路は `vinbero` と同じです。CNI 用の常駐 daemon はありません。
- IPAM は network configuration の `ipam` に書いた IPAM plugin（host-local、whereabouts など）に委譲します。
- NetworkAttachmentDefinition（以下 NAD）1 つが VRF 1 つに対応します。

## 接続の形

pod ごとに veth を 1 組作ります。host 側の名前は `vb` + (container ID と interface 名の hash) で、DEL は記録が無くても同じ名前を求められます。

```
pod netns                              node (host netns)
  net1  10.100.1.2/32   <--- veth --->   vbXXXXXXXXXXX  master tenant-a, XDP generic
  10.100.0.0/16 via 169.254.1.1 onlink   10.100.1.2/32 dev vbX... table 100 proto static
  neigh 169.254.1.1 = host veth MAC      neigh 10.100.1.2 = pod MAC
  (neighbour は両側とも nud permanent)
```

- pod 側には IPAM のアドレスを /32 で付けます。IPAM が返した prefix（例: /16）と `routes` は、どの interface にも付けない gateway `169.254.1.1` 経由の `onlink` 経路にします。gateway の neighbour は host veth の MAC で permanent に置くため、pod は ARP を出しません。host veth には作成時にランダムな locally-administered unicast MAC（`IFLA_ADDRESS`、`NET_ADDR_SET`）を明示して付け、systemd-udev の既定の `MACAddressPolicy=persistent` による書き換えを防ぎます。primary network の default route には触れません。IPAM が `0.0.0.0/0` を返した場合や、primary と同じ宛先の経路を返した場合は置き換えずに ADD を失敗させます。
- host 側の veth は VRF device に enslave します。同じ node の pod 間は kernel の VRF table で折り返します。VRF は vinberod が `VrfCreate` または config の `vrfs.entries[]` で作成します。`no_unreachable_default` が未指定で、`internal.bpf.fib_lookup_tbid` が `off` でなく、kernel が `BPF_FIB_LOOKUP_TBID` に対応していれば、table は IPv4 / IPv6 の unreachable default で終わります。詳細は [vrf.md](vrf.md#kernel-device-facet) と [テナントの分離](#テナントの分離) を参照してください。unreachable default がある間、VRF table にも headend の表にも無い宛先へ pod が net1 から送ったパケットは node の kernel が ICMP unreachable を返して止め、main table には進みません。
- host 側に pod の /32 を `proto static` で VRF table に入れます。vinberod の route watcher は redistribute `static` が `RTPROT_STATIC` だけを拾うため、これが VPNv4 広告の起点になります。あわせて pod の permanent neighbour を入れ、End.DT4 の decap 後の `bpf_fib_lookup` が `NO_NEIGH` に落ちないようにします。binding の `endpoint_behavior` に control plane plugin の codepoint を書くと、[srv6_bgp.md](srv6_bgp.md#広報と取り消し) のとおり End.DT4 の SID ではなく plugin の SID で同じ /32 を広告します。このとき CNI plugin の動作は変わりません。
- host veth は `DeviceAttach` で XDP / TC に載せ、`VrfAcAdd` で VRF の ingress AC にします。
- MTU は既定で 1436 です。1500 の underlay から外側 IPv6 header（40）と SID 1 つの SRH（8 + 16）を引いた値です。

pod から別 node の pod への packet は host veth の XDP で処理します。BGP で学んだ pod の VRF の headend entry（`headend_v4_map` の /32）に一致すると、SRv6 で encap して underlay へ redirect します。host veth は VRF の AC のため、外側の IPv6 ヘッダの経路は VRF table を使わず main table で引きます。相手の node では End.DT4 が decap し、VRF table の /32 と permanent neighbour で host veth へ転送します。

## network configuration

```json
{
  "cniVersion": "1.0.0",
  "name": "tenant-a",
  "type": "vinbero",
  "server": "127.0.0.1:8080",
  "vrf": "tenant-a",
  "tableId": 100,
  "rd": "65000:100",
  "rts": [{"family": "vpnv4", "rt": "65000:100", "direction": "both"}],
  "locator": "LOC1",
  "ipam": {"type": "whereabouts", "range": "10.100.0.0/16"}
}
```

| field | 既定値 | 意味 |
|---|---|---|
| `server` | `127.0.0.1:8080` | vinberod の RPC address (`internal.server.bind`)。`host:port` か URL |
| `mode` | `l3` | `l3` または `l2` ([L2 mode](#l2-mode)) |
| `vrf` / `tableId` | 必須 | VRF 名と kernel の table。無ければ作り、あれば同じ table か検証します。vinberod の別の VRF の device がすでに使う table を書くと、ADD は失敗します (2 つの tenant の経路が 1 つの table に混ざるためです)。vinberod の外で作った VRF との重なりは調べません。`global` と table 0 / 253-255 は使えません。`tableId` は L2 mode では使いません |
| `rd` / `rts` / `locator` | 省略可 | BGP binding。3 つそろえて書きます。`rts[].family` は `vpnv4` / `vpnv6`、`direction` は `import` / `export` / `both` (省略時 `both`) |
| `maxPrefixes` | 0 (無制限) | binding を作るときの広告数の上限 |
| `deviceMode` | `generic` | host veth の XDP attach mode。`generic` / `driver` |
| `mtu` | 1436 | veth 両端の MTU (1280..65535、0 は既定値)。1280 未満の interface には kernel が IPv6 の状態を作らず、host veth を入口にした外側 IPv6 の経路の lookup が失敗するので、ADD は拒否します |
| `txChecksumOffload` | `false` | `true` にすると pod 側 interface の TX checksum offload を残します。既定では ADD が切ります ([pod の TX checksum offload](#pod-の-tx-checksum-offload)) |
| `dataDir` | `/var/lib/vinbero/cni` | attachment の記録を置く directory。記録は container ID と interface 名ごとの file で、DEL と CHECK が読みます。ADD の network configuration と `CNI_ARGS` も記録し、DEL の来ない pod の片付けに使います ([pod が DEL なしに消えたとき](#pod-が-del-なしに消えたとき)) |
| `opLog` | 無し | ADD / DEL / CHECK の 1 回ごとに JSON を 1 行追記する file の絶対 path ([操作の記録](#操作の記録)) |
| `ipam` | 必須 | 委譲先の IPAM plugin の設定 |

binding の扱いは次のとおりです。

- `rd`、`rts`、`locator` を書くと、ADD は VRF に binding が無い場合に `redistribute: [static]` 付きで作成します。
- binding がすでにあれば書き換えません。RD、locator、NAD に書いた family の route target、および指定があれば `maxPrefixes` が一致し、`static` を redistribute していることを確かめます。一致しなければ ADD を失敗させます。binding の所有者が vinberod の config や別の NAD かもしれないためです。
- RD と RT の書き方は [srv6_bgp.md](srv6_bgp.md#rd-と-rt-の書き方) のとおりです。65535 を超える AS 番号を使うときは、plugin と vinberod を同じ版にそろえます。前の版の plugin は、点で区切った `1.4464:100` と vinberod が返す `70000:100` を別の値とみなして ADD を失敗させます。
- 書かなければ binding には触れません。vinberod の config で VRF と binding を宣言する使い方です。
- plugin の `endpoint_behavior` を指定した binding（`default_locator` は省略可）を vinberod 側で定義して使うときは、NAD に `rd`・`rts`・`locator` を書かず binding を vinberod に任せます。NAD に書くと、一致確認のために vinberod の binding と同じ `default_locator` 名が必要になります。
- vpnv4 / vpnv6 の RT を持つ binding が 1 つも無い間、その family の VPN 経路はすべて受け入れられます。binding の作成や削除で import 判定が変わると、vinberod は受信済み経路を再評価します。最初の binding 作成時点で全受け入れは終わり、どの VRF も import しない経路は data plane から消えます。評価は ADD の RPC とは別に非同期で行い、失敗時はログに残して再試行します。詳細は [srv6_bgp.md](srv6_bgp.md#binding-と-locator-の変更による再評価) を参照してください。

## ADD / DEL / CHECK

ADD は次の順に進みます。

1. attachment をアドレス無しで `dataDir` に記録します。network configuration と `CNI_ARGS` を含むため、途中で plugin や node が止まっても DEL と掃除が lease を解放できます。containerd のように CNI の結果を保存していない sandbox へ DEL を送らない runtime でも、掃除が片付けます。
2. IPAM ADD で IPv4 アドレスを取得し、記録に書き足します。以降の手順で失敗したときは DEL と同じ手順で巻き戻します。
3. veth を作成し、`txChecksumOffload: true` でなければ pod 側の TX checksum offload を切ってから pod 側を設定します。作成直後の確認で失敗したときは veth を消し、IPAM の lease と記録だけを戻します。消す前に veth がすでに消えていてもエラーにしません。
4. VRF が無ければ `VrfCreate` を呼び、必要なら `VrfBgpBind` を呼びます。
5. VRF の device が `tableId` の table を持つ VRF として host にあることを確かめ、host veth を enslave します。その後、`VrfAcAdd` と `DeviceAttach` を呼びます。AC には、veth が消えたら vinberod が外す印（`remove_with_interface`）を付けます。
6. 最後に VRF table へ /32 と neighbour を入れます。veth が data plane に載ってから広告が出ます。

手順 1・2 で IPAM ADD が失敗したときは、lease 作成後に失敗した可能性があるため IPAM DEL で解放して記録を消し、エラーを返します。IPAM plugin を起動できなかった場合は IPAM DEL を省き、記録を消します。2 分の期限切れや signal で plugin が応答前に停止した場合は、後続の DEL または掃除で IPAM DEL を実行します。次のいずれかに該当するときは lease が残っている可能性があるため記録を残します。

- 2 分の期限切れや signal で IPAM plugin が応答前に停止した場合
- 結果を読めず、その後の IPAM DEL も失敗した場合
- IPAM DEL が CNI error code 11（後で再試行）を返した場合

ADD と IPAM DEL の両方がそれ以外のエラーを返したときは、誤設定のまま記録が増え続けるのを防ぐため記録を残しません。

手順 4 でこの ADD が VRF を作り、その後の bind を vinberod が拒否したときは、作った VRF を消します。誤った `tableId` の VRF が残ると、設定を直しても後続の ADD が失敗し続けるためです。前の ADD が VRF を作ったあと bind の応答を得ずに終了した場合（timeout や途中停止）も同じです。

plugin は自分で作った VRF に bind 前の印（`dataDir` の `.unbound-vrf-<vrf>`）を付けます。後の ADD が bind を拒否されたときは、この印が付いた VRF を消します。印は device の ifindex と kernel の boot ID を持ちます。VRF に binding ができたとき、VRF が作り直されたとき、または node が再起動したときに印は消えます。

以下の VRF は bind 拒否時にも消しません。

- 印が消えた VRF
- VRF と違う `tableId` の ADD で確認停止した VRF
- ADD 以前から kernel にあった VRF
- 他の interface が入っている VRF

bind 拒否より前に設定を直した場合は、`vinbero vrf delete` で VRF を消してください。

vinberod は VRF の有無を自身の記録で答えるため、ADD は bind の前に host の device を確かめます。device が Vinbero の外で消されたり作り直されたりしていればエラーを返します。復旧するには vinberod を再起動します。再起動すると消えた device を作り直し、広告用の SID も割り当て直します。手で入れた SID がその VRF を指している場合は [vrf.md](vrf.md) のとおり作り直してください。同じ名前の device が VRF でないか別 table にある場合は、先にその device を消してから vinberod を起動してください。

DEL は記録を読み、逆順に /32 と neighbour の削除（withdraw）、`DeviceDetach`、`VrfAcRemove`、veth の削除、IPAM DEL を行います。どの手順もすでに存在しない状態を成功として扱います。pod の netns を消すと kernel が veth の対を少し遅れて消すため、DEL が見つけた host veth が直後に消えることもあります。この場合も veth と一緒に消える /32、neighbour、veth 自身は消えたものとして扱います。

記録が無い場合（ADD の途中停止や DEL の再実行）も、veth の名前を導出できるため data plane 側は片付きます。途中の手順が失敗すると記録を残してエラーを返します。`VrfAcRemove` が失敗した場合は veth の削除と IPAM DEL を行いません。veth を消せなかった場合も、pod がまだそのアドレスを使えるため IPAM DEL を行いません。これは L2 mode や vinberod に届かないときも同じです。vinberod に届かない場合の動作は [vinberod に届かないとき](#vinberod-に届かないとき) を参照してください。

記録も導出した名前の host veth も無い場合は、node に残るものは lease だけです。veth 作成前に止まった ADD の記録（veth の MAC を持たない記録）で host veth が無い場合も同様です。この場合は IPAM DEL を行い、veth の attach と AC を外すよう vinberod に 1 度だけ頼みます。待ち時間は RPC の timeout 1 回分または停止の締切までで、応答が無くてもエラーが返っても成功を返します。vinberod は消えた veth の AC、attach、L2 回線を自分で外すためです。L2 mode でも同じです。IPAM DEL が失敗した場合はエラーを返し、runtime の再実行を待ちます。

記録が無い状態や decode できない状態で DEL が失敗すると、導出結果・command の設定・`CNI_ARGS` を DEL 作成の印付きで記録します。runtime が DEL を再実行しなくても、veth 消失後の掃除がその記録を片付けます。次の DEL や ADD はこの記録を使わず自分の network configuration を使うため、設定を直してやり直せば lease を解放できます。

IPAM DEL は、記録に残した ADD の network configuration と `CNI_ARGS` で実行します。lease は ADD 時の `ipam` 節が指す pool と保存先にあるため、後から `ipam` 節を書き換えた設定で DEL が来ても元の lease を解放できます。ADD が前の attachment を片付けるときも同じです。記録が無い場合や、旧版の記録で network configuration が含まれない場合は、command の network configuration と `CNI_ARGS` を使います。

DEL は network configuration に ADD と同じ検証をかけません。ADD で拒否された設定や、書き換え・plugin 更新で無効になった設定でも片付けられるようにするためです。型違いの field（`tableId` を文字列で書いた場合など）は warning を出して無視します。ただし `dataDir` の型が違う場合は記録の場所が分からないため失敗します。`ipam.type` が記録にも command の設定にも無い場合も、何も片付けずに失敗します。絶対 path でない `opLog` は warning を出して無視します。掃除も同じ扱いで記録を読みます。

記録 file が decode できない場合（旧版 plugin の書き込み中停止で空 file が残った場合など）は stderr に warning を出します。そのうえで記録が無い場合と同じ手順で片付け、file を消します。ADD が前の attachment の記録を decode できない場合も同じ手順で片付けてから pod を接続します。記録は disk に書き出してから rename し、rename も disk に同期してから次へ進みます。

vinberod がエラーを返した DEL が再実行されるかは runtime に依存します。DEL を再実行する runtime なら次の DEL で残りを片付けます。Multus の thick plugin は delegate の DEL 失敗を runtime に伝えません。再実行は行われませんが、pod の netns 消失後に [pod が DEL なしに消えたとき](#pod-が-del-なしに消えたとき) の掃除が記録・IPAM lease・AC を片付けます。

VRF と binding は最後の pod が消えても残します。

CHECK は記録と IPAM CHECK に加え、pod 側のアドレス、host 側の VRF 所属と /32、`DeviceList` の attach を確かめます。whereabouts のように CHECK を実装しない IPAM plugin が返す `not implemented` は無視します。`txChecksumOffload` が `false` なら pod 側の TX checksum offload が off であることも確かめます。pod 側の gateway neighbour（`169.254.1.1`）と host veth の MAC の一致は検査しません。`MACAddressPolicy=persistent` 下で作られた既存 pod の MAC 一致を確認するには、pod 内の `ip -n <pod-netns> neigh show 169.254.1.1 dev <ifname>` と host 側の `ip link show dev <host-veth>` を比較してください。

### vinberod に届かないとき

停止中や再起動中で vinberod に接続できない、または時間内に応答が無い L3 mode の DEL は、次の順で片付けて成功を返します。L2 mode の挙動は [L2 mode の ADD / DEL / CHECK](#add--del--check-1) を参照してください。Multus の thick plugin は delegate の DEL 失敗を runtime に伝えないため、DEL を失敗させると残った資源を片付ける機会が失われます。

1. /32 と neighbour を消します。この手順には vinberod は不要です。
2. `DeviceDetach` と `VrfAcRemove` が届かなければ、すぐに veth を消して（pod の interface も同時に消えます）IPAM DEL を行います。
3. vinberod の応答を待って `DeviceDetach` と `VrfAcRemove` をやり直します。待機の上限は、その停止で plugin が最初に vinberod に届かなかった時刻から 10 秒です。vinberod が戻れば通常の DEL と同じく終わります。
4. 応答が無いまま締切を過ぎても記録を消して成功を返します。stderr に warning を出し、op log の `daemonUnreachable` を立てます。

停止状態は `dataDir` ごとに管理します。L3 mode の片付け処理が vinberod に届かないまま進むと、`dataDir/.daemon-unreachable` に停止開始時刻と最終失敗時刻を記録します。この対象には DEL、ADD の巻き戻し、前 attachment の片付け、L2 command からの掃除が含まれます。成功した ADD と、vinberod から応答を得た L3 mode の片付けおよび L3 mode の CHECK はこの file を消します。ただし応答を得た呼び出しの開始後に別の command が到達不能を記録していれば、そちらが新しいため消しません。CHECK は記録を書かず、L2 mode の CHECK は読み取りもしません。L2 mode の片付けは記録を更新せず、host veth がなく未配線の attachment を外すときだけ読み取ります。

最後に届かなかった時刻から 2 秒以内に attachment の [lock](#lock) を取った command は同じ停止の一部とみなします。2 秒より後に lock を取った command が届かなければ新しい停止として数えます。この締切は、ADD 中の `.node.lock` の待ち時間と、L2・L3 mode の ADD および L3 mode の初回の片付けで vinberod に送る RPC に適用します。
netlink の操作にはこの締切を適用しません。bind 拒否後の VRF 削除は RPC timeout まで待ちます。締切まで 1 秒未満のときは 1 秒で打ち切ります。L2 mode の片付けでは、host veth がなく、host ifindex も両端の MAC も記録されていない場合（記録自体がない場合を含む）だけこの締切を使います。どちらの mode でも CHECK は通常の RPC timeout を使います。

この仕組みにより、接続を拒否して停止している vinberod に対し、L3 mode の DEL が同時または連続で届いても 1 件ずつ 10 秒は待ちません。すべて同じ締切まで待つだけで済み、待機中も別 pod の command は進みます。同じ停止の中で締切後に lock を取った DEL は待たずに進み、DEL の間隔が 2 秒より空けば新しい停止として再び最大 10 秒待ちます。vinberod が一度復旧して再度停止した場合は別の停止になりますが、1 つの command の実行中に復旧と再停止が起きた場合は同じ停止として扱います。lock 取得から到達不能が判明するまでの時間（遅い IPAM ADD など）では停止は区切れません。

接続はできるが応答しない vinberod では各 RPC が timeout（10 秒）まで待ちます。停止最初の L3 mode DEL は `DeviceDetach` と `VrfAcRemove` で 20 秒かかり、後続の L3 mode DEL は締切か 1 秒で打ち切られます。L2 mode DEL は 3 つの RPC で 30 秒かかります。ただし `VrfAcRemove` が届かなければ bridge member の削除は呼びません。L2 mode の片付けと CHECK は停止を記録しないため、それらが 2 秒以上待った後の command は新しい停止になります。L2 mode の network だけが使う `dataDir` では停止を数えないため、すべての command が RPC ごとの timeout まで待ちます。

vinberod に残る AC と attach は vinberod 自身が片付けます。AC には `remove_with_interface` が付いているため、veth が消えた AC は起動時または次の AC の RPC 時の reconcile で外れます。reconcile の仕組みは [vrf.md](vrf.md#ingress-facet) を参照してください。待機前に veth を消すのは、待機中に vinberod が起動しても起動時の reconcile で AC を外せるようにするためです。attach も [device_attach.md](device_attach.md#消えた-interface-の後始末) のとおり link 削除や再起動時に外れます。停止中に消した /32 は、vinberod が起動時に VRF table を読み直すため広告されません。

vinberod が `VrfAcAdd` の応答で印を返さなかった場合（印に未対応の vinberod）は、vinberod が AC を自動で消しません。前の版の plugin の記録で network configuration が無い場合（veth 作成前に止まった ADD の記録を除く）も同様です。このときは上記の手順を取らず、`VrfAcRemove` が届くまで veth・IPAM lease・記録を残してエラーを返します。

L3 mode の ADD の途中で vinberod に届かなかった場合も、veth・IPAM lease・記録を待たずに片付けてから ADD のエラーを返します。AC は `VrfAcAdd` より前なら追加しておらず、追加済みでも印が付いています。L2 mode の ADD は L2 mode の DEL と同じ順で巻き戻すため、vinberod に届かなければ記録を残してエラーを返します。

### pod が DEL なしに消えたとき

runtime の crash や node の再起動では、DEL が来ないまま pod の netns が消えることがあります。veth の対は netns と一緒に消えるため、host veth の無い記録の pod はすでに interface を持ちません。ADD と DEL は、前の掃除から 10 秒以上経っていれば自身の処理後に `dataDir` の記録を調べ、host veth が無いものを DEL と同じ手順で片付けます。前回の掃除時刻は `dataDir/.swept` の mtime に記録し、片付けた件数は op log の `swept` に出力します。

掃除の IPAM DEL は記録内の ADD 設定と `CNI_ARGS` を使い、対象 pod の container ID と interface 名に対して実行します。vinberod への呼び出しは待機せず 1 回だけ行い、記録の `server` は使わず現在の command の `server` を使います。node 上の vinberod は 1 つであり、operator が後からアドレスを変えていれば古いアドレスでは応答を得られないためです。

mode ごとの掃除の挙動は次のとおりです。

- L3 mode の記録は vinberod に届かなくても lease と記録を片付けます。AC は上記のとおり vinberod が自動で外します。
- L2 mode の記録と、vinberod が印を返さなかった L3 mode の記録は、DEL と同じく vinberod に届くまで lease と記録を残し、次の掃除でやり直します。
- veth の MAC を持たない記録（veth 作成前に止まった ADD の記録）は、mode によらず [ADD / DEL / CHECK](#add--del--check) のとおり lease を解放して記録を消します。

掃除は 1 回あたり 5 秒で打ち切り、残りは次の掃除に回します。掃除は command の結果を返す前に実行するため、node 再起動後に記録が多く残っていても pod の ADD が runtime の期限を超えないようにするためです。期限は IPAM DEL と vinberod の RPC にも適用され、期限が来ると IPAM plugin の process も止めて記録を残します。vinberod への RPC は記録 1 件あたり最大 2 秒待ちます。応答が無ければその回の掃除では以後 vinberod を呼ばず、応答が必要な記録は次回に回し、応答が不要な記録だけを片付けます。処理順は毎回変えるため、期限まで終わらない記録があっても他の記録の片付けは進みます。

pod の netns と一緒に kernel が消した /32 は、vinberod が link 削除を検知して VRF table を読み直し、広告を取り下げます。撤回の流れは [srv6_bgp.md](srv6_bgp.md#広報と取り消し) を参照してください。DEL が netns 消失より後に来た場合も同じです。

掃除は対象 attachment の lock を待たずに取得できた場合だけ、記録が存在して host veth が無いことを再確認してから片付けます。記録作成から veth 作成までの ADD を含め、その attachment の command が実行中なら飛ばして次の掃除でやり直します。network configuration を持たない旧版の記録は対象外です。読み込み不能や decode 不能、または名前と中身が一致しない file も対象外とし、それらの path を stderr に warning として出します。

掃除は同じ `dataDir` を使う ADD と DEL の中で実行します。DEL の来ない pod が消えた後、その node で CNI の command が 1 回も来なければ、記録と lease は次の command まで残ります。AC については vinberod の次の起動か次の AC の RPC で外れます。

CNI 1.1 の GC（`cni.dev/valid-attachments`）には対応しません。containerd の CRI は GC を呼ばず、Multus も cluster network にだけ渡すため、secondary network には届かないからです。

### lock

ADD / DEL / CHECK は、対象 attachment（container ID と interface 名）の lock を始めから終わりまで保持します。lock は `dataDir/locks/` 配下の attachment ごとの file に対する flock です。これにより同じ attachment の command は直列に実行され、記録・veth・アドレス・vinberod の状態が競合しません。

IPAM plugin の process もこの lock を引き継ぎます。runtime が期限切れで plugin だけを kill した場合、kernel が `PR_SET_PDEATHSIG` で IPAM process も停止させ、その終了後に lock が外れます。そのため次の DEL が終わった後に、残った IPAM process が lease を書くことはありません。別の attachment の command は IPAM や vinberod への RPC を含めて並行に進みます。IPAM plugin は並行実行を前提としており、vinberod 側も RPC を安全に直列処理します。

複数の attachment が共有する状態は、`dataDir` にある 2 つの lock で守ります。

- `.node.lock` は `VrfCreate` と `VrfBgpBind` を直列に実行し、bind 前の VRF の印（`.unbound-vrf-<vrf>`）も守ります。VRF が bind 済みと分かった ADD は、この lock を待たずに取れたときだけ印を消し、取れなければ後続の ADD に任せます。ADD はまず lock なしで `VrfShow` と `VrfBgpList` を呼び、不足がある場合だけ lock を取って再確認してから作成します。同じ VRF の最初の pod が同時に来ても、`VrfBgpBind` は既存 binding を置き換えるため 1 つだけが bind し、残りは既存 binding を確認します。事前確認が lock の外にあるため、応答しない vinberod への同時 ADD も 1 つずつ順には待たず各自の timeout で終わります。なお `VrfShow` には `skip_member_check` を付け、vinberod が host の全 interface を読まないようにします。詳細は [vrf.md](vrf.md) を参照してください。
- `.marker.lock` は停止の印（`.daemon-unreachable`）と掃除の印（`.swept`）の読み書きだけを守ります。RPC をまたいで保持しないため、attachment を片付ける command が他 command の RPC を待つことはありません。

L2 mode の bridge domain 確認と bridge の hardening は lock を取りません。hardening は固定値を書き込むだけなので、並行実行しても結果は同じです。

lock の取得順序は、attachment の lock を持ったまま `dataDir` の lock を取る方向だけで、逆順はありません。2 つの `dataDir` lock を同時に持つこともなく、掃除も他 attachment の lock を待たずに試みるため、デッドロックは起きません。

lock の待機時間には上限があります。attachment の lock と `.node.lock` は最大 1 分です。停止中の `VrfCreate` 前の `.node.lock` は配線の締切まで待ちます。取得できなければ、待った lock の path を含むエラーで失敗します。`.marker.lock` は最大 1 秒で、取得できなければ warning を出し、印を読み書きせずに進みます。attachment の記録を消した command は lock 解放前に lock file を削除します。待機していた別の command は lock 取得後に削除を検知すると開き直すため、同じ attachment の lock が重複することはありません。

前の版の plugin は command 全体で `dataDir/.lock` を排他ロックします。現在の版の command は `.lock` を共有ロックで持つため、現在版どうしは並行に動きつつ、upgrade 途中に前の版の command と同時実行されることを防ぎます。

### 操作の記録

`opLog` を指定すると、plugin は ADD / DEL / CHECK を 1 回実行するごとに、その file へ JSON Lines 形式で JSON を 1 行追記します。attachment の記録は DEL が成功すると消えますが、この file には DEL も残ります。Multus の thick plugin のように DEL の失敗を runtime に返さない環境でも、どの pod の DEL がなぜ失敗したかを追跡できます。

```json
{"command":"ADD","containerId":"7f3c...","ifName":"net1","network":"tenant-a","podNamespace":"default","podName":"web-1","address":"10.100.1.2","start":{"wall":"2026-01-01T00:00:00.100000000Z","monoNs":81234567890},"locked":{"wall":"2026-01-01T00:00:00.101000000Z","monoNs":81235567890},"end":{"wall":"2026-01-01T00:00:00.180000000Z","monoNs":81314567890}}
```

| field | 意味 |
|---|---|
| `command` | `ADD`、`DEL`、`CHECK` |
| `containerId` / `ifName` | runtime が渡した container ID と interface 名 |
| `network` | network configuration の `name` |
| `podNamespace` / `podName` | `CNI_ARGS` の `K8S_POD_NAMESPACE` / `K8S_POD_NAME`。無ければ省きます |
| `address` | 成功した ADD が返した pod のアドレス |
| `start` | plugin が command を受け取った時刻 |
| `locked` | その attachment の lock ([lock](#lock)) を取った時刻。`start` との差が、同じ attachment の別の command を待った時間です。lock を取る前に失敗した場合は省きます |
| `end` | plugin の処理を終えた時刻。ADD の結果を stdout に書き出すのはこの後です |
| `error` | 失敗したときのエラー |
| `daemonUnreachable` | vinberod に届かないまま attachment を片付けたとき `true` ([vinberod に届かないとき](#vinberod-に届かないとき)) |
| `swept` | この command が片付けた、DEL なしに消えた pod の attachment の数 ([pod が DEL なしに消えたとき](#pod-が-del-なしに消えたとき)) |

時刻は wall clock（UTC）と `CLOCK_MONOTONIC` の ns（`monoNs`）の 2 種類です。`monoNs` は wall clock を調整しても戻ったり飛んだりしません。また time namespace を共有する container を含め、同一 kernel 上の process どうしで引き算できます。

JSON 誤りや ADD・CHECK での必須 field 欠落などで設定が読めない command は、path が不明のため記録を省略します。file に書けなくても command の結果は変わらず、plugin は stderr に warning を出すだけです。path は通常の file である必要があり、symlink は辿らず FIFO などには書きません。plugin は追記するだけでローテーションしないため、大きくなったら運用側で切り詰めます。書き込みは `O_APPEND` で 1 行を 1 回の write で行うため、並行する command の行は混ざらず、切り詰めた後の行は file 先頭から続きます。

## vinberod 側に必要な設定

```yaml
internal:
  devices: [eth0]            # underlay
  server:
    bind: "127.0.0.1:8080"   # network configuration の server
bgp:
  global:
    local_asn: 65000
    router_id: "10.0.0.1"
    listen_port: 179         # 既定の -1 は listen しない
    source_locator: LOC1
    auto_advertise: true     # VRF table の static 経路を VPNv4 で広告する
    next_hop: "2001:db8::1"  # この node の loopback
  locators:
    - name: LOC1
      prefix: fd00:1::/48
      block_len: 32
      node_len: 16
      function_len: 16
      argument_len: 64
  peers:
    - neighbor: "2001:db8::2"
      peer_asn: 65000
      families: [vpnv4]
```

vinberod は `--bgp-enabled` を付けて起動します。付けないと `bgp` の設定があっても BGP は動きません。`listen_port` の既定値 `-1` では TCP の listen をしないので、node どうしの iBGP には例のように `179` を指定します。`router_id`、`next_hop`、locator の `prefix` は node ごとに変えます。

network configuration から作った binding は state file に保存され、再起動後も同じ内容で戻ります。永続化の詳細は [persistence.md](persistence.md#vrf-の-bgp-binding) を参照してください。config で宣言した binding も再起動後に残り、どちらでも VRF table に残っている /32 は再び広告されます。host veth の attach と plugin が足した AC も state file から戻ります。vinberod が止まっている間に veth が消えた分は戻さずに外します。

network configuration の `locator` は config の `bgp.locators` で宣言するか、`vinbero locator create` で登録します。API で登録した locator も state file に保存され、再起動時に binding より前に戻ります。そのため [persistence.md](persistence.md#locator) のとおり、そのまま広告が続きます。VRF、binding、locator を config で宣言しておくと、node の設定を config だけで把握できます。

```yaml
vrfs:
  entries:
    - name: tenant-a
      table_id: 100
bgp:
  vrf_bindings:
    - vrf_name: tenant-a
      rd: "65000:100"
      default_locator: LOC1
      redistribute: [static]
      families:
        vpnv4:
          route_targets:
            - rt: "65000:100"
              direction: both
```

`vrfs.default_deny: true` にすると、どの VRF の AC でもない interface の packet をすべて drop します。underlay の interface も対象なので、`global` VRF の AC にしてください。そうしないと [vrf.md](vrf.md) のとおり SRv6 も BGP も止まります。

```yaml
vrfs:
  default_deny: true
  entries:
    - name: global
      acs:
        - interface: eth0    # underlay
```

## node の準備

各 node に、vinberod の起動より前に次を設定します。node の再起動で消えるため、起動のたびに必要です。

- BGP の peer と `next_hop` に使う loopback の IPv6 アドレス（/128）を付与します。
- ほかの node の loopback への経路を追加します。BGP の TCP 送信元を loopback にするため `src` を指定します。
- ほかの node の locator への経路を追加します。
- IPv4 と IPv6 の forwarding の sysctl を有効にします。

node 1 の例です。underlay は eth0 で、node 2 の eth0 のアドレスを `2001:db8:12::2` とします。

```bash
ip -6 addr add 2001:db8::1/128 dev lo
ip -6 route add 2001:db8::2/128 via 2001:db8:12::2 dev eth0 src 2001:db8::1
ip -6 route add fd00:2::/48 via 2001:db8:12::2 dev eth0
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
```

`bpf_fib_lookup` は forwarding が無効な interface では失敗するため、この 2 つは必須です。SRv6 は XDP が処理するので通常は `seg6_enabled` を要りません。ただし、他ノードの prober が SID 2 個以上の SR Policy を通して probe するノードでは必要です。詳細は [ecmp.md](ecmp.md#prober) を参照してください。

kindnet の kind-masq-agent など、primary CNI によっては cluster CIDR 外への通信を masquerade します。
その場合は node の起動のたびに、次の除外規則を `MASQUERADE` の規則より前に挿入します。
IPv4 と IPv6 の両方を masquerade する dual-stack の cluster では、`iptables` と `ip6tables` の両方に設定します。

同じ node の pod 間で kernel が転送する packet は、node の netfilter を通ります。
host veth に転送する packet は NAT の対象から外します。
`vb` で始まる interface がすべて Vinbero の host veth なら `vb+` を使えます。ほかにもあれば、host veth の名前を個別に指定してください。
host veth には IPv4 アドレスがないため、masquerade しようとすると packet が捨てられ、`dmesg` に `vbXXXXXXXXXXX ate my IP address` と出ます。

```bash
iptables -t nat -I POSTROUTING 1 -o vb+ -j RETURN
ip6tables -t nat -I POSTROUTING 1 -o vb+ -j RETURN
```

L2 モードで `br_netfilter` が bridge 経由の packet を netfilter に通すと、`POSTROUTING` での出力先は bridge になります。
この場合、`-o vb+` だけでは除外できず、同じ node の pod 同士が通信できなくなることがあります。
L2 の bridge ごとに、network 設定の `bridge` の名前 (後の例では `br-l2`) を指定して規則を追加します。

```bash
iptables -t nat -I POSTROUTING 1 -o br-l2 -j RETURN
ip6tables -t nat -I POSTROUTING 1 -o br-l2 -j RETURN
```

CNI が node 自身の IPv6 通信も masquerade すると、接続先からは TCP の送信元が `eth0` のアドレスに見え、設定した BGP neighbor と一致しません。
node 1 では、ローカルの socket から `2001:db8::1/128` を送信元として各 node の loopback 宛てに送る packet だけを除外します。
送信元は node ごとに自分のアドレスに置き換えてください。
送信元の範囲だけで除外すると、転送する packet やほかの宛先への通信も `KUBE-POSTROUTING` を通らなくなります。

```bash
ip6tables -t nat -I POSTROUTING 1 -m owner --socket-exists -s 2001:db8::1/128 -d 2001:db8::/64 -j RETURN
```

[prober](ecmp.md#prober) が同じ loopback から SR Policy 経由で probe を送る場合は、必要に応じて先頭 SID の locator 宛てのローカル probe も除外します。
たとえば、先頭 SID が `fd00:2::/48` に含まれる場合、node 1 には次の規則を追加します。
送信元の loopback と locator は経路に合わせて置き換えてください。

```bash
ip6tables -t nat -I POSTROUTING 1 -m owner --socket-exists -s 2001:db8::1/128 -d fd00:2::/48 -j RETURN
```

## 導入

1. 各 node を [node の準備](#node-の準備) のとおり準備します。
2. `make build` で生成される `out/bin/vinbero-cni` を、各 node に `/opt/cni/bin/vinbero` として配置します。`type` の値が binary 名になります。v0.2.0 以降の release では `vinbero-cni_<version>_linux_amd64` としても配布します。`scripts/install_vinbero.sh` が入れるのは `vinberod` と `vinbero` だけなので、この binary は DaemonSet の initContainer で配る構成を想定しています。
3. vinberod を host network で `--bgp-enabled` を付けて起動し、上記の設定を適用します。
4. NAD を作成します。

```yaml
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata:
  name: tenant-a
spec:
  config: |
    {
      "cniVersion": "1.0.0",
      "name": "tenant-a",
      "type": "vinbero",
      "vrf": "tenant-a",
      "tableId": 100,
      "ipam": {"type": "whereabouts", "range": "10.100.0.0/16"}
    }
```

pod は `k8s.v1.cni.cncf.io/networks: tenant-a` の annotation で接続します。whereabouts は cluster 全体でアドレスを払い出すため、node をまたいで同じ range を使えます。host-local は node ごとに重ならない range を書きます。`routes` に cluster 全体の range を足すと、pod は別 node の pod にも net1 で届きます。

## テナントの分離

NAD ごとに VRF が分かれ、pod の通信は次のように VRF の中に閉じます。

- pod の /32 は NAD の `tableId` の VRF table に入り、permanent neighbour は pod ごとの host veth に付きます。
- host veth はその VRF の AC なので、pod が net1 に送った packet はその VRF の headend entry だけで引かれます。一致しなければ global VRF も別の VRF も引かずに kernel へ渡し、kernel はその VRF table を引きます。table に無い宛先は unreachable default で止まります。ただし `vrfs.entries[]` に `no_unreachable_default` がある場合、kernel が `BPF_FIB_LOOKUP_TBID` 非対応の場合、または `internal.bpf.fib_lookup_tbid: "off"` の場合は unreachable default が入らず main table へ進みます。詳細は [vrf.md](vrf.md#encap-の外側の経路) を参照してください。
- 別の node の pod の /32 は、受信した経路の RT がその VRF の import RT に一致したときだけ、その VRF の headend entry になります。

そのため pod が net1 で届くのは、同じ VRF の pod と、その VRF が import した経路の宛先です。同じ node の pod には VRF table、別 node の pod には SRv6 で届きます。VRF table が unreachable default で終わらない上記の場合は、main table の宛先にも届きます。`NET_ADMIN` を持つ pod が net1 経由の経路を足しても、別の VRF の pod へは encap されません。tenant の AC から来た packet は node の local SID も使えないため、別 VRF の End.DT4 SID に送っても decap されません。詳細は [vrf.md](vrf.md#local-sid-と-ac) を参照してください。

### 同じ subnet を別の NAD で使う

VRF が違えば、NAD どうしで subnet が重なっていても、同じアドレスが 2 つの tenant にあっても構いません。同じ node でも別の node でも、それぞれの pod は自分の VRF の pod にだけ届きます。2 つ目の NAD では次の 4 点を 1 つ目と変えます。

- `vrf` と `tableId` を分けます。
- RD を分けます。pod の /32 は各 VRF の RD で広告されるため、2 つの VRF が同じ RD で同じ /32 を広告すると BGP 上で 1 つの経路になり、片方が届かなくなります。
- route target を分けます。import RT が相手の VRF の export RT と重なると、相手の経路も取り込みます。
- IPAM の pool を分けます。whereabouts は range ごとに 1 つの pool で払い出すため、`ipam` に NAD ごとの `network_name` を書いて pool を分けます。host-local は network の `name` ごとに lease を持つため、`name` が違えば別々に払い出します。

```json
"ipam": {"type": "whereabouts", "range": "10.100.0.0/16", "network_name": "tenant-b"}
```

同じ VRF の中でアドレスが重ならないようにするのは IPAM の役目で、plugin は検査しません。同じ VRF を指す NAD を複数作る場合は、range が重ならないようにします。

## L2 mode

L2 mode（`mode: l2`）は pod を EVPN の bridge domain に接続します。host 側 veth を bridge の port にし、pod には IPAM のアドレスを on-link で付けます。同じ network の pod は、別 node でも 1 つの Ethernet segment を共有します。別 node の pod へは SRv6 L2VPN（End.DT2U/DT2M）で届き、MAC 経路は EVPN RT2、BUM の宛先は RT3 で配ります。詳細は [fdb_vrf.md](fdb_vrf.md) と [bridge_domain.md](bridge_domain.md) を参照してください。

### bridge domain の所有

bridge domain（bridge device と `bd_id`）は node の vinberod config の `vrfs.entries[].bridge` で事前に宣言します。plugin は bridge domain を作りも壊しもせず、最後の pod が消えても残します。そのため 1 つの network に参加する node 数は pod の有無を問わず、その bridge domain を宣言した node の数で決まります。宣言した各 node は他 node の flood slot を 1 つずつ消費します。上限は 1 つの bridge domain あたり remote PE 32 台（計 33 node）です。詳細は [bum_mode.md](bum_mode.md) を参照してください。参加しない node では宣言しないでください。

### network configuration

```json
{
  "cniVersion": "1.0.0",
  "name": "tenant-l2",
  "type": "vinbero",
  "mode": "l2",
  "vrf": "tenant-l2",
  "bridge": "br-l2",
  "bdId": 100,
  "rd": "65100:1001",
  "rts": [{"family": "evpn", "rt": "65000:100", "direction": "both"}],
  "locator": "LOC1",
  "mtu": 1422,
  "ipam": {"type": "whereabouts", "range": "10.200.0.0/16"}
}
```

| field | 既定値 | 意味 |
|---|---|---|
| `mode` | なし | `l2` |
| `vrf` | 必須 | bridge domain を持つ VRF の名前。config で bridge facet を宣言した VRF と一致させます。`tableId` は使えません |
| `bridge` / `bdId` | 必須 | config で宣言した bridge device 名と `bd_id`（1..65535）。plugin は VRF がこの bridge facet を持つことを確認し、無ければ ADD を失敗させます |
| `rd` / `rts` / `locator` | 省略可 | EVPN binding。3 つそろえて書きます。`rts[].family` は `evpn` だけです。書けば binding が無い VRF に `redistribute` なしで binding を作り、書かなければ config の binding を使います |
| `mtu` | 1422 | 範囲は L3 と同じ 1280..65535 です。bridge の MTU は最小の port に合わせて下がり、1280 未満では hardening に使う bridge の IPv6 設定も消えます。既定値は underlay 1500 から外側 IPv6（40）、SID 1 つの SRH（24）、内側 Ethernet（14）を引いた値です |
| `deviceMode` / `dataDir` / `opLog` / `server` / `maxPrefixes` / `txChecksumOffload` | L3 と同じ | L3 mode と同じ仕様です |
| `ipam` | 必須 | IPv4 のみ。委譲先の IPAM。1 つの bridge domain では node 間で重ならない払い出しが必要です（whereabouts、または host-local を node ごとに range 分け） |

RD は node ごと、RT は tenant ごとにそろえます。推奨は、config で node 固有の binding と locator を宣言し、NAD には共通の bridge・`bdId`・VRF と IPAM を書く形です。

### 接続の形

```
pod netns                               node (host netns)
  net1  10.200.1.5/16 (on-link)  <-veth->  vbXXXXXXXXXXX  master br-l2, XDP generic
  (gateway なし。同じ subnet は ARP で)              br-l2  bd_id 100  (L3 role なし)
```

- pod 側には IPAM の prefix をそのまま on-link で付けます。疑似 gateway も permanent neighbour も使いません。L2 は直結 subnet だけを運ぶため、IPAM が外部経路や default route を返すと ADD は失敗します。IPv6 IPAM は範囲外で、IPAM が IPv6 を返すと失敗しますが、Ethernet としての IPv6/ND は運べます。
- host 側 veth は bridge の member にし（`VrfBridgeMemberAdd`）、tenant の AC（`{veth, VLAN 0}`）に追加し（`VrfAcAdd`）、`bd_id` 付きの `headend_l2` 回線を作成したうえで（`HeadendL2Create`）、`DeviceAttach` で XDP に載せます。
- どちらの BUM mode でも、ADD で pod の MAC を bridge の static FDB に登録します。tc BUM mode では、pod がまだ 1 フレームも送っていなくても RT2 を広告でき、無言の pod にも別 node から届きます。
- この static FDB は sticky にします。別の port が同じ MAC を送信元にしてフレームを送っても kernel は entry を移しません。移ってしまうと、DEL が pod の port で entry を見つけられず entry と RT2 の広告が残るためです。

pod が net1 に送ったフレームは host veth の XDP で処理します。宛先 MAC が RT2 で学習済みなら End.DT2U で SRv6 encap して相手 node へ送ります。未知 unicast や broadcast/multicast は BUM として RT3 の相手へ flood します。相手 node では End.DT2U/DT2M が decap し、bridge domain の FDB で local の pod へ届けます。

### bridge に L3 の役割を持たせない (host stack の分離)

bridge domain の bridge は L2 専用であり、IP アドレスも gateway も持ちません。ただし bridge device には host の IP 入力経路があるため、pod が bridge の MAC 宛にフレームを送ると host stack に届きます。underlay 用に forwarding が有効なため、この経路を塞がないと別 PE の SID 宛フレームが別 tenant で decap される恐れがあります。また IPv4 や GTP-U が node のサービスや別 PE の headend に届くこともあります。

plugin は pod 側を down に保ったまま、pod の port を bridge に入れる前に bridge device の両 family の経路を塞ぎます。さらに port を up にする前に port の設定を入れ、CHECK でどちらも検証します。

| 設定 | 値 | 塞ぐもの |
|---|---|---|
| bridge の tc ingress の filter `vinbero_cni_drop` | すべて drop | bridge が host stack に渡すフレームすべて（IPv4、IPv6、ARP、VLAN tag 付きを含む）。下の sysctl で止まらない送信元 0.0.0.0 の broadcast と link-local multicast もここで止まります |
| pod の port の `group_fwd_mask` | 0xfffd | 予約 group address（`01:80:c2:00:00:0X`）宛のフレーム。既定では bridge が転送せず port 上で host stack に渡すため、bridge 側の設定が効きません。この設定により他 multicast と同じく転送し、host stack 向けは上の filter で止めます |
| `net.ipv6.conf.<bridge>.disable_ipv6` | 1 | bridge の IPv6 stack 全体（link-local、ND 応答、IPv6 forwarding）。別 BD の SID 宛の SRv6 もここで止まります |
| `net.ipv4.conf.<bridge>.forwarding` | 0 | bridge で受けた IPv4 の forwarding |
| `net.ipv4.conf.<bridge>.rp_filter` | 1 | strict RPF。bridge は pod source への戻り経路を持たないため、pod アドレス送信元のパケットを source 検証で落とします。0.0.0.0 送信元の broadcast、link-local multicast（224.0.0.0/24）、`conf.all.rp_filter=2` の node での loose 動作は上の filter で止めます |
| `net.ipv4.conf.<bridge>.arp_ignore` | 8 | local address 宛の ARP 応答 |
| `net.ipv4.conf.<bridge>.{accept_local,route_localnet,proxy_arp}` | 0 | local source の受信、127/8 の route、proxy ARP |
| `net.mpls.conf.<bridge>.input` | 0 | MPLS（kernel が対応する場合） |

これらの設定は L2 の転送を壊しません。host veth の XDP は host stack より前に動き、decap 後の redirect も bridge ingress を通らない L2 送信だからです。FDB 学習も L2 のみで完結します。bridge の filter と sysctl は bridge device の属性のため daemon 再起動では消えません。bridge 作り直しや node 再起動で消えた場合は次の ADD が入れ直します。`group_fwd_mask` は port が bridge にいる間だけ残ります。未対応版の plugin で作った pod や、bridge 再作成時に残っていた pod の port には作り直すまで入らず、CHECK が失敗を報告します。

filter は `cls_bpf` と `clsact` qdisc を使い、priority 1、handle 1 に入ります。kernel がこれらを持たないときや、別の filter がすでに同じ場所にあるときは ADD が失敗します。bridge ingress の他の tc filter は priority 2 以上だとこの filter が先にすべて drop するため動きません。priority 1 はこの filter 専用にしてください。同じ priority への後付け filter や TCX ingress program は先に動くため、bridge device に付けないでください。`br_netfilter` が有効な node では、bridge を通る IP パケットはこの filter より前に netfilter の規則を通ります。

filter を bridge に置くのは、host veth の ingress に載る TCX program が後続の tc filter を飛ばすためです。LLDP・LACP・802.1X など予約 group address 宛のフレームは同じ bridge domain の他 pod にも届くようになります。なお別 node には従来どおり BUM として届きます。bridge の STP を有効にしても pod の port から来た BPDU は転送されます。また bridge 上に VLAN interface を作っても、pod からのフレームは届きません。分離が崩れるため、operator は bridge に IP アドレスや gateway を付けないでください。

同じ理由で、EVPN IRB の gateway（`vinbero vrf irb-attach`）を持つ bridge domain には L2 network を置けません。IRB は bridge に anycast MAC と anycast address を付けて ARP・ND・ルーティング対象パケットを node stack で受けます。一方、hardening は IPv6 無効化・ARP 抑止・filter による全破棄を行うため gateway が失われます。

そのため ADD と CHECK は、`VrfShow` が IRB を返す bridge domain をエラーで拒否します。vinberod 側も `vinbero_cni_drop` filter を持つ bridge への IRB attach を拒否します。この 2 つの確認は 1 つの transaction ではないため、IRB attach と最初の pod の ADD が同時に走ると両方成功する場合があります。その場合は後の CHECK と vinberod 再起動で検出されます。hardening は最後の pod が消えた後も bridge に残ります。IRB に転用するには、[vrf.md](vrf.md#bridge-facet) のとおり bridge facet を detach・再 attach して bridge を作り直します。

operator が `headend-l2` などで bridge domain を直接組む場合も、bridge を VRF device に enslave しない限り同じ露出があります。これは [vrf.md](vrf.md#local-sid-と-ac) で述べている VRF device に enslave されていない AC の一例です。bridge に同じ sysctl と ingress 全 drop の tc filter を、各 port に同じ `group_fwd_mask` を設定してください。

### ADD / DEL / CHECK

ADD は次の順で進みます。VRF 0 への露出を避けるため、pod 側は最後まで down に保ちます。

1. L3 mode と同じく attachment をアドレス無しで記録してから IPAM ADD で IPv4 アドレスを得て、記録に書き足します。
2. config の bridge facet を確認します。
3. bridge を hardening します。vinberod は bridge の有無を自身の記録で答えるため、該当名の device が bridge でない場合や、Vinbero 外で作り直されて ifindex が記録と違う場合は何も変えず（binding も作らず）ADD を失敗させます。古い bridge を指したままだと tc BUM の MAC 広告や他 node からの転送が届かなくなるためです。復旧には vinberod を再起動して新しい bridge を引き取らせます。CHECK も同じ検査を行います。
4. binding を書いていれば確認し、無ければ作成します。
5. veth を作り、`txChecksumOffload: true` でなければ pod 側を down のまま TX checksum offload を切ります。
6. host veth を bridge の member にし、予約 group address を転送するよう port に `group_fwd_mask` を設定してから up にします。
7. `VrfAcAdd`、`HeadendL2Create`（`bd_id`）、`DeviceAttach` で front door を用意します。
8. pod MAC を bridge の static FDB に登録します。
9. 最後に pod 側に on-link アドレスを付けて up にします。

`headend_l2_map`、`dx2v_map`、`esi_map` の各 entry は API で最後に書き込んだ側の所有となり、CNI が扱うのは自分で作った host veth の VLAN 0 回線だけです。

DEL は記録の mode に従い、host veth の名前と ifindex を照合します。ifindex の記録がなければ MAC で照合します。どちらもなければ veth かどうかだけで判断するため、記録が消えた後に DEL を再実行すると同名の別の veth を削除することがあります。一致すれば以下を実行します。host veth がなければ回線と veth の削除を省き、別 interface が同じ名前を使っていれば lease 解放と記録削除だけを行います。

通常は最初に host veth を down にします。その後、逆順に static FDB、`HeadendL2Delete`、`DeviceDetach`、`VrfAcRemove`、bridge member 削除、veth 削除、IPAM DEL を実行します。down にするのは、pod 稼働中に net1 だけを外した際、host veth 経由で pod が node の IP stack に届くのを防ぐためです。転送を止めてから AC と member を外し、AC と member が消えるまで veth と lease を解放しません。host veth を down にできないときは何も外さずエラーを返し、`VrfAcRemove` が失敗したときも bridge から外しません。

`not_found` は対象ごとの成功として扱います。bridge port になる前に ADD が失敗した host veth で static FDB 削除が `EOPNOTSUPP` を返した場合も、消す entry が無いため成功とみなします。netns 消失、DEL 途中の veth 消失、DEL 再実行にも対応します。bridge domain と binding は最後の pod が消えても残します。

host veth が無い状態で記録や MAC が無い DEL は、L3 mode と同じく lease を解放して成功を返します。詳細は [ADD / DEL / CHECK](#add--del--check) を参照してください。それ以外は vinberod に届かない間も [vinberod に届かないとき](#vinberod-に届かないとき) の手順は取らず、上記の順を保って記録を残しエラーを返します。pod の netns 消失後に veth が無くなった場合は、[pod が DEL なしに消えたとき](#pod-が-del-なしに消えたとき) の掃除が vinberod 到達時に残りを片付けます。

CHECK では記録と IPAM CHECK、pod の on-link アドレス、bridge の hardening を検証します。あわせて host veth の member 所属と up、`bd_id` の回線、device attach も確かめます。`txChecksumOffload` が `false` なら pod 側の TX checksum offload が off であることも確認します。`mode` の無い旧記録は L3 として読むため、古い plugin が作った attachment の DEL と CHECK もそのまま動きます。

### restart と上限

daemon を再起動しても、state file から bridge facet・member・binding・VRF の `vrf_id`・実行時 AC・L2 回線が戻ります。その後 BGP から RT2・RT3・FDB・peer を受け直し、CNI を呼び直さずに既存の L2 pod を転送します。詳細は [persistence.md](persistence.md) を参照してください。

ADD の成功は、すべての remote PE がこの node の経路をすでに入れたことを意味しません。remote node の bridge domain で flood slot 32 個が埋まるなど peer index に空きが無いと、経路はすぐには入りません。その場合、daemon の log に `EVPN route not installed: the bridge domain has no free peer index` と出力され、空き index ができた時点で経路が入ります。operator は `vinbero bd-peer list --bd-id N` と daemon の log で参加 node 数と peer を確認してください。

## pod の TX checksum offload

veth は TX checksum offload を持ちます。そのため既定では pod の stack が UDP / TCP / SCTP の checksum 計算を device に任せ、`CHECKSUM_PARTIAL` のまま送信します。host veth の headend は XDP で encapsulate して redirect しますが、後段で内側 checksum は仕上げられません。

- generic XDP の redirect は skb を driver に直接渡し、kernel の software fallback（`validate_xmit_skb`）を経由しません。
- native XDP では packet が checksum の状態を持たない frame になります。
- underlay の NIC は外側 packet の L4 checksum として処理しようとするため、SRv6 header の後ろにある内側 transport header を見つけられません。たとえば mlx5 は独自に header を解析し、`csum_start` を使いません。

結果として受信側の pod は checksum 誤りで packet を捨てます。veth の underlay では受信側が skb の checksum 状態を信用するため表面化しませんが、物理 NIC 経由では破棄されます。

そこで ADD は pod 側 interface（`net1`）の TX checksum offload を切ります。pod の stack が送信前に checksum を計算するため、attach mode や underlay NIC の種類を問わず内側の checksum が正しくなります。この設定には次のコストと制約があります。

- pod の CPU が送信 packet の checksum を software で計算します。
- TSO は checksum offload を前提にするため `net1` の TSO も off になります。GSO は残るため分割は pod 側 veth で software が行います。
- offload は ADD 時に設定します。TX checksum offload を切らない旧 plugin で作った pod は作り直すまで on のままで、CHECK が失敗を報告します。
- `NET_ADMIN` を持つ pod は offload を on に戻せます。戻すとその pod の UDP と TCP が届かなくなることがあります。

`txChecksumOffload: true` は、virtio-net のように `csum_start` と `csum_offset` の位置で checksum を仕上げる device だけを underlay に使う network 向けの設定です。この設定では TSO も on のまま残ります。ただし generic XDP では MTU を超える大きさの TSO packet が redirect 時に捨てられ、TCP が再送で回復するまで遅延します。

同じ現象は local stack が送信する veth や tap に headend を付ける場合全般に当てはまります。物理 NIC の受信側に付けた headend では、外部機器から届く packet の checksum がすでに完了しているため影響を受けません。

## 制約

- IPv4 のみ対応します。L2 mode を含め IPAM が IPv6 を返すと ADD は失敗しますが、L2 mode で Ethernet フレーム上の IPv6/ND を運ぶことはできます。
- 1 つの pod に同じ subnet または同じ `routes` の宛先を持つ 2 つの NAD は付けられません。pod の経路表は 1 つのため、L3 mode では経路追加時に、L2 mode ではアドレス付与前の経路検査で 2 つ目の ADD が失敗します。subnet が一部重なるだけで一致しない場合は ADD に成功し、重複範囲には prefix の長い network が使われます。
- vinberod を再起動しても、network configuration から作った binding、plugin が足した AC、VRF の `vrf_id` は state file から戻ります。pod は再起動後も同じ VRF に分類され、同じ RD と RT で広告されます。config が同じ VRF を bind していれば config の binding が使われます。
- node 再起動時、Multus が CNI 設定を書き直す前に kubelet が pod の sandbox を作り直すことがあります。その pod は primary network だけで Running になり `net1` がありません。`k8s.v1.cni.cncf.io/network-status` annotation は古い値のまま残るため、再起動後は pod 内の `net1` を確認し、無ければ pod を作り直してください。
- いずれかの bridge domain が xdp モードで動いている node（`settings.l2.bum_mode: xdp` または `settings.l2.bridge_domains[]` の上書きがあり host が対応している場合）では、host veth の attach mode を `internal.bpf.device_mode` と一致させる必要があります。`device_mode: driver` の node では `deviceMode: driver` を指定しないと ADD が失敗します。
- `deviceMode: driver`（veth の native XDP）では、host veth へ redirect した frame を pod 側 veth が受け取るために pod 側 veth にも XDP program か GRO が必要です。plugin はそれを設定しないため、既定の `generic` を使ってください。
- MTU は SID 1 つの SRH を前提としています。SR Policy で transport SID を足す場合や underlay の MTU が異なる場合は `mtu` を明示してください。L2 mode は内側 Ethernet 分の 14 byte を差し引いた 1422 が既定です。
- L2 mode の BUM は TC が既定（`settings.l2.bum_mode: tc`）、attach mode は generic です。XDP BUM と native attach での L2 pod は MAC の即時撤回と pod 側 veth の受信条件を別に扱うため、現時点では TC/generic を使ってください。
- L2 mode の bridge domain 内では pod どうしが 1 つの L2 に属し、相互分離はありません。NetworkPolicy は primary network のものであり、`net1` には効きません。

## 関連ドキュメント

- [device_attach.md](device_attach.md): `DeviceService` と実行時 attach
- [vrf.md](vrf.md): VRF オブジェクトと AC
- [srv6_bgp.md](srv6_bgp.md): VPNv4 の auto-advertise
- [fdb_vrf.md](fdb_vrf.md): End.DT2 / bridge domain のデータプレーン (L2 mode)
- [bridge_domain.md](bridge_domain.md): bridge domain と MAC 学習
- [bum_mode.md](bum_mode.md): BUM の複製と flood slot
- [persistence.md](persistence.md): 再起動で残るもの
- [examples/cni-l3](../../../examples/cni-l3/): L3 mode の 2 PE E2E
- [examples/cni-l2](../../../examples/cni-l2/): L2 mode の 2 PE E2E
